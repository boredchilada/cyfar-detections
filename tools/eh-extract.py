#!/usr/bin/env python3
"""Offline extractor for EtherHiding and Web3 indicators.

Extracts EVM contract addresses, eth_call JSON-RPC payloads, function
signatures mapped to 4-byte selectors via built-in Keccak-256, known
selectors, and public/private RPC endpoints from plain text, .gz files,
or stdin. Strictly offline with standard library imports only.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import gzip
import io
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
import zlib

DEFAULT_MAX_FILE_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_GZIP_BYTES = 16 * 1024 * 1024
MAX_GZIP_RATIO = 100.0
GZIP_RATIO_MIN_OUTPUT = 1 * 1024 * 1024
REDACTED_TOKEN = "<REDACTED_RPC_TOKEN>"
MAX_CONTEXT_LEN = 160

_MASK64 = (1 << 64) - 1


class InputError(Exception):
    """Raised when an input source cannot be read or decoded."""


class InputLimitError(InputError):
    """Raised when an input exceeds size limits."""


class GzipBombError(InputLimitError):
    """Raised when gzip input exceeds decompression size or ratio limits."""


def _keccak_round_constants() -> Tuple[int, ...]:
    rc: List[int] = []
    r = 1
    for _ in range(24):
        c = 0
        for j in range(7):
            if r & 1:
                c ^= 1 << ((1 << j) - 1)
            r = ((r << 1) ^ ((r >> 7) * 0x71)) & 0xFF
        rc.append(c)
    return tuple(rc)


_KECCAK_RC = _keccak_round_constants()


def _rotl64(val: int, shift: int) -> int:
    if shift == 0:
        return val
    return ((val << shift) | (val >> (64 - shift))) & _MASK64


def _keccak_f1600(lanes: List[int]) -> None:
    for rc in _KECCAK_RC:
        # Theta
        c = [
            lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            dx = d[x]
            for y in range(0, 25, 5):
                lanes[x + y] ^= dx

        # Rho and Pi
        x, y = 1, 0
        current = lanes[x + 5 * y]
        for t in range(24):
            x, y = y, (2 * x + 3 * y) % 5
            idx = x + 5 * y
            shift = ((t + 1) * (t + 2) // 2) % 64
            current, lanes[idx] = lanes[idx], _rotl64(current, shift)

        # Chi
        for y in range(0, 25, 5):
            row = lanes[y : y + 5]
            for x in range(5):
                lanes[y + x] = row[x] ^ (
                    (~row[(x + 1) % 5] & _MASK64) & row[(x + 2) % 5]
                )

        # Iota
        lanes[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Compute Ethereum Keccak-256 (original 0x01 padding, not NIST SHA3-256)."""
    rate = 136
    lanes = [0] * 25

    offset = 0
    length = len(data)
    while offset + rate <= length:
        block = data[offset : offset + rate]
        for i in range(17):
            lanes[i] ^= int.from_bytes(block[8 * i : 8 * (i + 1)], "little")
        _keccak_f1600(lanes)
        offset += rate

    rem = data[offset:]
    pad = bytearray(rate)
    pad[: len(rem)] = rem
    pad[len(rem)] ^= 0x01
    pad[rate - 1] ^= 0x80
    for i in range(17):
        lanes[i] ^= int.from_bytes(pad[8 * i : 8 * (i + 1)], "little")
    _keccak_f1600(lanes)

    return b"".join(lanes[i].to_bytes(8, "little") for i in range(4))


def function_selector(signature: str) -> str:
    """Return the 0x-prefixed 4-byte EVM selector for a canonical signature."""
    return "0x" + keccak256(signature.encode("utf-8"))[:4].hex()


KNOWN_SIGNATURES: Tuple[str, ...] = (
    "panelAddress()",
    "owner()",
    "get()",
    "transferOwnership(address)",
    "renounceOwnership()",
    "getPanelAddress()",
    "getString()",
    "getString(address)",
    "getString(bytes32)",
    "getUrl()",
    "getURL()",
    "getC2()",
    "getHost()",
    "getData()",
    "getData(bytes32)",
    "getAddress()",
    "getConfig()",
    "getPayload()",
    "getDomain()",
    "getServer()",
    "getValue()",
    "getValue(string)",
    "getTarget()",
    "getLink()",
    "getMessage()",
    "getCommand()",
    "getScript()",
    "getText()",
    "getContent()",
    "setPanelAddress(string)",
    "setEndpoint(bytes32,string)",
    "set(string)",
    "setUrl(string)",
    "setData(string)",
    "setValue(string)",
    "setString(string)",
    "update(string)",
)

KNOWN_SELECTORS: Dict[str, str] = {
    function_selector(sig): sig for sig in KNOWN_SIGNATURES
}

_ZERO_ARG_SIGNATURES: Set[str] = {
    sig[:-2] for sig in KNOWN_SIGNATURES if sig.endswith("()")
}

# Known public RPC host -> chain hint mapping.
PUBLIC_RPC_HOSTS: Dict[str, str] = {
    # Base
    "mainnet.base.org": "base",
    "developer-access-mainnet.base.org": "base",
    "base-rpc.publicnode.com": "base",
    "base.publicnode.com": "base",
    "base.llamarpc.com": "base",
    "base.drpc.org": "base",
    "base.meowrpc.com": "base",
    "base.blockpi.network": "base",
    "base.gateway.tenderly.co": "base",
    "base-mainnet.public.blastapi.io": "base",
    "base-pokt.nodies.app": "base",
    "base.rpc.subquery.network": "base",
    # BNB Smart Chain (BSC)
    "bsc-dataseed.binance.org": "bsc",
    "bsc-dataseed1.binance.org": "bsc",
    "bsc-dataseed2.binance.org": "bsc",
    "bsc-dataseed3.binance.org": "bsc",
    "bsc-dataseed4.binance.org": "bsc",
    "bsc-dataseed1.defibit.io": "bsc",
    "bsc-dataseed2.defibit.io": "bsc",
    "bsc-dataseed3.defibit.io": "bsc",
    "bsc-dataseed4.defibit.io": "bsc",
    "bsc-dataseed1.ninicoin.io": "bsc",
    "bsc-dataseed2.ninicoin.io": "bsc",
    "bsc-dataseed3.ninicoin.io": "bsc",
    "bsc-dataseed4.ninicoin.io": "bsc",
    "bsc-dataseed.bnbchain.org": "bsc",
    "bsc-rpc.publicnode.com": "bsc",
    "bsc.publicnode.com": "bsc",
    "bsc.drpc.org": "bsc",
    "bsc.llamarpc.com": "bsc",
    "bsc.meowrpc.com": "bsc",
    "bsc.blockpi.network": "bsc",
    "bsc-mainnet.public.blastapi.io": "bsc",
    "bsc-pokt.nodies.app": "bsc",
    "bsc.rpc.blxrbdn.com": "bsc",
    "binance.llamarpc.com": "bsc",
    # Polygon
    "polygon-rpc.com": "polygon",
    "polygon-bor.publicnode.com": "polygon",
    "polygon-bor-rpc.publicnode.com": "polygon",
    "polygon.publicnode.com": "polygon",
    "polygon.drpc.org": "polygon",
    "polygon.llamarpc.com": "polygon",
    "polygon.meowrpc.com": "polygon",
    "polygon.gateway.tenderly.co": "polygon",
    "polygon.blockpi.network": "polygon",
    "polygon-mainnet.public.blastapi.io": "polygon",
    "polygon-pokt.nodies.app": "polygon",
    "polygon.rpc.subquery.network": "polygon",
    "rpc-mainnet.maticvigil.com": "polygon",
    "matic-mainnet.chainstacklabs.com": "polygon",
    # Ethereum
    "ethereum-rpc.publicnode.com": "eth",
    "ethereum.publicnode.com": "eth",
    "eth.llamarpc.com": "eth",
    "eth.drpc.org": "eth",
    "eth.meowrpc.com": "eth",
    "cloudflare-eth.com": "eth",
    "rpc.flashbots.net": "eth",
    "eth.merkle.io": "eth",
    "mainnet.gateway.tenderly.co": "eth",
    "eth-mainnet.public.blastapi.io": "eth",
    "ethereum.blockpi.network": "eth",
    "eth-pokt.nodies.app": "eth",
    "rpc.builder0x69.io": "eth",
    "rpc.mevblocker.io": "eth",
    "rpc.payload.de": "eth",
    # Arbitrum
    "arb1.arbitrum.io": "arb",
    "arbitrum-one-rpc.publicnode.com": "arb",
    "arbitrum-one.publicnode.com": "arb",
    "arbitrum.publicnode.com": "arb",
    "arbitrum.drpc.org": "arb",
    "arbitrum.llamarpc.com": "arb",
    "arbitrum.meowrpc.com": "arb",
    "arbitrum.gateway.tenderly.co": "arb",
    "arbitrum.blockpi.network": "arb",
    "arbitrum-one.public.blastapi.io": "arb",
    "arb-pokt.nodies.app": "arb",
    # Optimism
    "mainnet.optimism.io": "op",
    "optimism-rpc.publicnode.com": "op",
    "optimism.publicnode.com": "op",
    "optimism.drpc.org": "op",
    "optimism.llamarpc.com": "op",
    "optimism.meowrpc.com": "op",
    "optimism.gateway.tenderly.co": "op",
    "optimism.blockpi.network": "op",
    "optimism-mainnet.public.blastapi.io": "op",
    "op-pokt.nodies.app": "op",
}

# Multi-chain public RPC hosts where the first path segment names the chain.
_MULTICHAIN_PUBLIC_HOSTS: Set[str] = {
    "rpc.ankr.com",
    "1rpc.io",
    "rpc.poolz.finance",
}

_PRIVATE_PROVIDER_SUFFIXES: Tuple[str, ...] = (
    ".quiknode.pro",
    ".quicknode.com",
    ".g.alchemy.com",
    ".alchemyapi.io",
    ".infura.io",
    ".nodereal.io",
    ".getblock.io",
    ".chainstack.com",
    ".moralis.io",
    ".pokt.network",
)

_KNOWN_RPC_DOMAIN_SUFFIXES: Tuple[str, ...] = (
    ".publicnode.com",
    ".drpc.org",
    ".llamarpc.com",
    ".meowrpc.com",
    ".gateway.tenderly.co",
    ".blockpi.network",
    ".blastapi.io",
    ".nodies.app",
) + _PRIVATE_PROVIDER_SUFFIXES

_SECRET_QUERY_KEYS: Set[str] = {
    "key",
    "apikey",
    "api_key",
    "api-key",
    "dkey",
    "token",
    "access_token",
    "auth",
    "secret",
    "project_id",
    "projectid",
    "app_id",
    "appid",
}

_CHAIN_ALIASES: Dict[str, str] = {
    "base": "base",
    "base-mainnet": "base",
    "bsc": "bsc",
    "bnb": "bsc",
    "bnb-mainnet": "bsc",
    "binance": "bsc",
    "polygon": "polygon",
    "polygon-mainnet": "polygon",
    "polygon-pos": "polygon",
    "matic": "polygon",
    "eth": "eth",
    "ethereum": "eth",
    "eth-mainnet": "eth",
    "arb": "arb",
    "arb1": "arb",
    "arbitrum": "arb",
    "arbitrum-one": "arb",
    "arbitrum-mainnet": "arb",
    "arb-mainnet": "arb",
    "op": "op",
    "opt": "op",
    "optimism": "op",
    "optimism-mainnet": "op",
    "opt-mainnet": "op",
}

_SOLIDITY_SIMPLE_TYPES: Set[str] = {
    "address",
    "bool",
    "string",
    "bytes",
    "uint",
    "int",
}
for _bits in range(8, 257, 8):
    _SOLIDITY_SIMPLE_TYPES.add(f"uint{_bits}")
    _SOLIDITY_SIMPLE_TYPES.add(f"int{_bits}")
for _n in range(1, 33):
    _SOLIDITY_SIMPLE_TYPES.add(f"bytes{_n}")

_IGNORED_SIG_NAMES: Set[str] = {
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "return",
    "func",
    "function",
    "typeof",
    "sizeof",
    "new",
    "delete",
    "error",
    "panic",
    "print",
    "println",
    "printf",
    "len",
    "cap",
    "make",
    "append",
    "close",
    "require",
    "assert",
    "revert",
    "emit",
} | _SOLIDITY_SIMPLE_TYPES

_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_ESC_RE = re.compile(r"\x1b[@-Z\\-_]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_WHITESPACE_RE = re.compile(r"\s+")

_EVM_ADDRESS_RE = re.compile(r"(?<![0-9a-fA-F])0[xX]([0-9a-fA-F]{40})(?![0-9a-fA-F])")
_ETH_CALL_RE = re.compile(r"(?<![a-zA-Z0-9_])eth_call(?![a-zA-Z0-9_])")
_TO_FIELD_RE = re.compile(
    r"""(?:["']?to["']?)\s*:\s*["'](0[xX][0-9a-fA-F]{40})["']"""
)
_DATA_FIELD_RE = re.compile(
    r"""(?:["']?(?:data|input)["']?)\s*:\s*["'](0[xX][0-9a-fA-F]{8,})["']"""
)
_FUNC_SIG_RE = re.compile(
    r"(?<![.\w:>])([a-zA-Z_][a-zA-Z0-9_]{1,63})\(([^()\r\n]{0,160})\)(?![ \t]*\{)"
)
_BARE_OR_HEX_SELECTOR_RE = re.compile(
    r"(?<![0-9a-fA-F#])(?:0[xX])?([0-9a-fA-F]{8})(?![0-9a-fA-F])"
)
_URL_RE = re.compile(
    r"""(?:https?|wss?)://[^\s"'<>`\\\}\]\)\x00-\x1f]+"""
)
_URL_SPLIT_RE = re.compile(
    r"^(?P<scheme>https?|wss?)://(?P<authority>[^/?#]+)(?P<path>/[^?#]*)?(?:\?(?P<query>[^#]*))?(?:#.*)?$",
    re.IGNORECASE,
)
_PATH_TOKEN_ALNUM_RE = re.compile(r"^[A-Za-z0-9]{20,}$")
_PATH_TOKEN_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_PATH_TOKEN_KEYISH_RE = re.compile(r"^[A-Za-z0-9_-]{20,}$")
_ARRAY_SUFFIX_RE = re.compile(r"^(.*?)((?:\[[0-9]*\])+)$")
_SAFE_SHELL_KEY_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_JSON_UNICODE_ESC_RE = re.compile(r"\\u([0-9a-fA-F]{4})")

_BARE_RPC_HOST_ALTERNATES = "|".join(
    re.escape(host) for host in sorted(PUBLIC_RPC_HOSTS.keys(), key=len, reverse=True)
)
_BARE_PUBLIC_RPC_RE = re.compile(
    r"(?<![a-zA-Z0-9._/-])(" + _BARE_RPC_HOST_ALTERNATES + r")(?![a-zA-Z0-9.-])",
    re.IGNORECASE,
)
_BARE_PRIVATE_RPC_RE = re.compile(
    r"(?<![a-zA-Z0-9._/-])([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.(?:quiknode\.pro|g\.alchemy\.com|infura\.io))(?![a-zA-Z0-9.-])",
    re.IGNORECASE,
)


@dataclass
class Finding:
    kind: str
    value: str
    chain_hint: Optional[str]
    line: int
    context: str
    source: str
    to: Optional[str] = None
    selector: Optional[str] = None
    selector_name: Optional[str] = None
    signature: Optional[str] = None
    arg_hex: Optional[str] = None
    arg_ascii: Optional[str] = None
    private: Optional[bool] = None
    redacted: Optional[bool] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "kind": self.kind,
            "value": self.value,
            "chain_hint": self.chain_hint,
            "line": self.line,
            "context": self.context,
            "source": self.source,
        }
        if self.to is not None:
            out["to"] = self.to
        if self.selector is not None:
            out["selector"] = self.selector
        if self.selector_name is not None:
            out["selector_name"] = self.selector_name
        if self.signature is not None:
            out["signature"] = self.signature
        if self.arg_hex is not None:
            out["arg_hex"] = self.arg_hex
        if self.arg_ascii is not None:
            out["arg_ascii"] = self.arg_ascii
        if self.private is not None:
            out["private"] = self.private
        if self.redacted is not None:
            out["redacted"] = self.redacted
        return out


@dataclass
class SourceResult:
    name: str
    bytes_scanned: int
    findings: List[Finding]


def sanitize_control_chars(text: str) -> str:
    """Strip ANSI escape sequences and C0/C1/bidi control characters."""
    cleaned = _ANSI_OSC_RE.sub("", text)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    cleaned = _ANSI_ESC_RE.sub("", cleaned)
    cleaned = cleaned.replace("\t", " ").replace("\r", " ").replace("\n", " ")
    cleaned = _CONTROL_CHARS_RE.sub("", cleaned)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    return cleaned


def is_valid_evm_address(hex_body: str) -> bool:
    """Exclude zero address and precompiles 0x00..01 through 0x00..0a."""
    if len(hex_body) != 40:
        return False
    try:
        val = int(hex_body, 16)
    except ValueError:
        return False
    return val > 0x0A


def _has_mixed_case(hex_body: str) -> bool:
    has_upper = any("A" <= ch <= "F" for ch in hex_body)
    has_lower = any("a" <= ch <= "f" for ch in hex_body)
    return has_upper and has_lower


def decode_bytes32_ascii(word_hex: str) -> Optional[str]:
    """Decode a 32-byte (64-hex) ABI word as printable ASCII when valid."""
    if len(word_hex) != 64:
        return None
    try:
        raw = bytes.fromhex(word_hex)
    except ValueError:
        return None
    if raw == b"\x00" * 32:
        return None

    # Standard Solidity right-padded bytes32 string (e.g. "collector\x00...")
    right_stripped = raw.rstrip(b"\x00")
    if right_stripped and all(0x20 <= b <= 0x7E for b in right_stripped):
        return right_stripped.decode("ascii")

    # Left-padded short string (require >= 4 non-space printable chars to avoid
    # colliding with ABI uint256 offsets like 0x20 or 0x40).
    left_stripped = raw.lstrip(b"\x00")
    if len(left_stripped) >= 4 and all(0x21 <= b <= 0x7E for b in left_stripped):
        return left_stripped.decode("ascii")

    return None


def _is_solidity_type(token: str) -> bool:
    t = token.strip()
    if not t:
        return False
    match = _ARRAY_SUFFIX_RE.match(t)
    if match:
        t = match.group(1)
    return t in _SOLIDITY_SIMPLE_TYPES


def _canonicalize_signature(name: str, raw_params: str) -> Optional[str]:
    if name in _IGNORED_SIG_NAMES:
        return None
    params_stripped = raw_params.strip()
    if not params_stripped:
        if name in _ZERO_ARG_SIGNATURES:
            return f"{name}()"
        return None
    parts = [p.strip() for p in params_stripped.split(",")]
    if not all(_is_solidity_type(p) for p in parts):
        return None
    return f"{name}({','.join(parts)})"


def _unescape_json_fragment(fragment: str) -> str:
    out = fragment
    for _ in range(2):
        out = out.replace('\\"', '"').replace("\\'", "'").replace("\\/", "/")

    def _replace_u(match: re.Match[str]) -> str:
        code = int(match.group(1), 16)
        if 0x20 <= code <= 0x7E:
            return chr(code)
        return match.group(0)

    out = _JSON_UNICODE_ESC_RE.sub(_replace_u, out)
    return out


def _extract_enclosing_object(fragment: str, rel_pos: int) -> str:
    """Return the enclosing {...} JSON/JS object around rel_pos, or empty string."""
    depth = 0
    obj_start = -1
    for i in range(rel_pos - 1, -1, -1):
        ch = fragment[i]
        if ch == "}":
            depth += 1
        elif ch == "{":
            if depth == 0:
                obj_start = i
                break
            depth -= 1
    if obj_start < 0:
        return ""

    depth = 0
    for i in range(obj_start, len(fragment)):
        ch = fragment[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return fragment[obj_start : i + 1]
    return fragment[obj_start:]


def _split_url(url: str) -> Optional[Tuple[str, str, str, str, str, str]]:
    """Return (scheme, userinfo, host, port, path, query) or None."""
    match = _URL_SPLIT_RE.match(url)
    if not match:
        return None
    scheme = match.group("scheme").lower()
    authority = match.group("authority")
    path = match.group("path") or ""
    query = match.group("query") or ""

    userinfo = ""
    hostport = authority
    if "@" in authority:
        userinfo, hostport = authority.rsplit("@", 1)

    host = hostport
    port = ""
    if ":" in hostport and not hostport.startswith("["):
        h, p = hostport.rsplit(":", 1)
        if p.isdigit():
            host = h
            port = p

    return scheme, userinfo, host.lower(), port, path, query


def _infer_chain_from_parts(host: str, path: str, query: str) -> Optional[str]:
    if host in PUBLIC_RPC_HOSTS:
        return PUBLIC_RPC_HOSTS[host]

    # Query network parameter (e.g. lb.drpc.org/ogrpc?network=polygon&dkey=...)
    if query:
        for pair in query.split("&"):
            if "=" in pair:
                k, v = pair.split("=", 1)
                if k.lower() in ("network", "chain"):
                    mapped = _CHAIN_ALIASES.get(v.lower())
                    if mapped:
                        return mapped

    # Multi-chain public path segments (e.g. rpc.ankr.com/base, 1rpc.io/matic)
    path_segs = [s.lower() for s in path.split("/") if s]
    if host in _MULTICHAIN_PUBLIC_HOSTS and path_segs:
        mapped = _CHAIN_ALIASES.get(path_segs[0])
        if mapped:
            return mapped

    # Subdomain / provider host heuristics
    labels = host.split(".")
    for label in labels:
        if label in _CHAIN_ALIASES:
            return _CHAIN_ALIASES[label]
        for token in label.split("-"):
            if token in _CHAIN_ALIASES:
                return _CHAIN_ALIASES[token]

    # Unqualified QuikNode (<slug>.quiknode.pro) or mainnet.infura.io defaults to eth
    if host.endswith(".quiknode.pro") and len(labels) == 3:
        return "eth"
    if host == "mainnet.infura.io":
        return "eth"

    # Path fallback for RPC hosts that put chain name in path
    for seg in path_segs[:2]:
        mapped = _CHAIN_ALIASES.get(seg)
        if mapped:
            return mapped

    return None


def _is_rpc_host(host: str, path: str, query: str) -> bool:
    if host in PUBLIC_RPC_HOSTS or host in _MULTICHAIN_PUBLIC_HOSTS:
        return True
    if host == "lb.drpc.org":
        return True
    for suffix in _KNOWN_RPC_DOMAIN_SUFFIXES:
        if host.endswith(suffix):
            return True
    labels = host.split(".")
    for label in labels[:-1]:
        if "rpc" in label or "jsonrpc" in label or "web3" in label:
            return True
    return False


def _is_private_provider_host(host: str) -> bool:
    for suffix in _PRIVATE_PROVIDER_SUFFIXES:
        if host.endswith(suffix):
            return True
    return False


def _looks_like_path_token(seg: str, provider_private: bool) -> bool:
    if not seg:
        return False
    lower = seg.lower()
    if lower in {
        "v1",
        "v2",
        "v3",
        "rpc",
        "public",
        "ogrpc",
        "mainnet",
        "ws",
        "wss",
        "http",
        "https",
        "base",
        "bsc",
        "bnb",
        "polygon",
        "matic",
        "eth",
        "ethereum",
        "arb",
        "arbitrum",
        "op",
        "optimism",
    }:
        return False
    if _PATH_TOKEN_ALNUM_RE.match(seg) or _PATH_TOKEN_UUID_RE.match(seg):
        return True
    if _PATH_TOKEN_KEYISH_RE.match(seg) and any(ch.isdigit() for ch in seg):
        return True
    if provider_private and len(seg) >= 8:
        return True
    return False


def classify_and_redact_rpc(
    raw_url: str, redact: bool = True
) -> Optional[Tuple[str, Optional[str], bool, bool]]:
    """Classify an RPC URL and redact private tokens unless redact=False.

    Returns (display_url, chain_hint, is_private, was_redacted) or None if the
    URL is not an RPC endpoint.
    """
    parts = _split_url(raw_url)
    if parts is None:
        return None
    scheme, userinfo, host, port, path, query = parts
    if not _is_rpc_host(host, path, query):
        return None

    chain_hint = _infer_chain_from_parts(host, path, query)
    provider_private = _is_private_provider_host(host)
    is_private = provider_private
    has_secret = False

    new_userinfo = userinfo
    if userinfo:
        is_private = True
        has_secret = True
        if redact:
            new_userinfo = REDACTED_TOKEN

    # Inspect path segments for provider keys or 20+ alnum tokens.
    new_path = path
    if path:
        segs = path.split("/")
        redacted_segs: List[str] = []
        for idx, seg in enumerate(segs):
            prev = segs[idx - 1].lower() if idx > 0 else ""
            is_provider_key_pos = (
                (host.endswith(".quiknode.pro") or host.endswith(".quicknode.com"))
                and idx == 1
                and bool(seg)
            ) or (
                (host.endswith(".g.alchemy.com") or host.endswith(".alchemyapi.io"))
                and prev == "v2"
                and bool(seg)
            ) or (
                host.endswith(".infura.io")
                and prev in ("v3", "v2")
                and bool(seg)
            )
            if is_provider_key_pos or _looks_like_path_token(seg, provider_private):
                is_private = True
                has_secret = True
                redacted_segs.append(REDACTED_TOKEN if redact else seg)
            else:
                redacted_segs.append(seg)
        new_path = "/".join(redacted_segs)

    # Inspect query parameters for API key names.
    new_query = query
    if query:
        pairs = query.split("&")
        redacted_pairs: List[str] = []
        for pair in pairs:
            if "=" in pair:
                k, v = pair.split("=", 1)
                if k.lower() in _SECRET_QUERY_KEYS and v:
                    is_private = True
                    has_secret = True
                    redacted_pairs.append(
                        f"{k}={REDACTED_TOKEN}" if redact else pair
                    )
                else:
                    redacted_pairs.append(pair)
            else:
                redacted_pairs.append(pair)
        new_query = "&".join(redacted_pairs)

    authority = host
    if port:
        authority = f"{authority}:{port}"
    if new_userinfo:
        authority = f"{new_userinfo}@{authority}"

    rebuilt = f"{scheme}://{authority}{new_path}"
    if new_query:
        rebuilt = f"{rebuilt}?{new_query}"

    was_redacted = bool(redact and has_secret)
    return rebuilt, chain_hint, is_private, was_redacted


def defang_url(value: str) -> str:
    """Defang hostname dots with [.] in a URL or bare hostname."""
    parts = _split_url(value)
    if parts is not None:
        scheme, userinfo, host, port, path, query = parts
        defanged_host = host.replace(".", "[.]")
        authority = defanged_host
        if port:
            authority = f"{authority}:{port}"
        if userinfo:
            authority = f"{userinfo}@{authority}"
        out = f"{scheme}://{authority}{path}"
        if query:
            out = f"{out}?{query}"
        return out
    return value.replace(".", "[.]")


def redact_urls_in_text(text: str) -> str:
    """Redact any private RPC URLs appearing inside a context snippet."""
    normalized = text.replace("\\/", "/")

    def _repl(match: re.Match[str]) -> str:
        raw = match.group(0)
        trimmed = raw.rstrip(".,;:)")
        suffix = raw[len(trimmed) :]
        classified = classify_and_redact_rpc(trimmed, redact=True)
        if classified is not None and classified[3]:
            return classified[0] + suffix
        return raw

    return _URL_RE.sub(_repl, normalized)


def defang_urls_in_text(text: str) -> str:
    """Defang URLs and known RPC hostnames inside a text snippet."""
    def _repl_url(match: re.Match[str]) -> str:
        raw = match.group(0)
        trimmed = raw.rstrip(".,;:)")
        suffix = raw[len(trimmed) :]
        return defang_url(trimmed) + suffix

    out = _URL_RE.sub(_repl_url, text)
    out = _BARE_PUBLIC_RPC_RE.sub(lambda m: m.group(1).replace(".", "[.]"), out)
    out = _BARE_PRIVATE_RPC_RE.sub(lambda m: m.group(1).replace(".", "[.]"), out)
    return out


def _make_context(
    lines: Sequence[str],
    line_idx: int,
    match_start: int,
    match_end: int,
    redact: bool,
) -> str:
    line = lines[line_idx]
    if redact and ("://" in line or ":\\/" in line):
        line = redact_urls_in_text(line)
        match_start = min(match_start, len(line))
        match_end = min(match_end, len(line))

    if len(line) > MAX_CONTEXT_LEN:
        half = (MAX_CONTEXT_LEN - (match_end - match_start)) // 2
        if half < 20:
            half = 20
        start = max(0, match_start - half)
        end = min(len(line), match_end + half)
        snippet = line[start:end]
        if start > 0:
            snippet = "..." + snippet
        if end < len(line):
            snippet = snippet + "..."
    else:
        snippet = line

    snippet = sanitize_control_chars(snippet)

    # For strings dumps where an address or selector sits alone on its line,
    # include an immediately adjacent non-empty line for analyst context.
    matched_text = sanitize_control_chars(line[match_start:match_end])
    if snippet == matched_text:
        neighbor = ""
        if line_idx > 0:
            prev_raw = lines[line_idx - 1]
            if redact and ("://" in prev_raw or ":\\/" in prev_raw):
                prev_raw = redact_urls_in_text(prev_raw)
            prev_clean = sanitize_control_chars(prev_raw)
            if prev_clean and len(prev_clean) <= 80:
                neighbor = prev_clean
        if not neighbor and line_idx + 1 < len(lines):
            next_raw = lines[line_idx + 1]
            if redact and ("://" in next_raw or ":\\/" in next_raw):
                next_raw = redact_urls_in_text(next_raw)
            next_clean = sanitize_control_chars(next_raw)
            if next_clean and len(next_clean) <= 80:
                neighbor = next_clean
        if neighbor:
            snippet = f"{neighbor} | {snippet}"

    if redact and ("://" in snippet or ":\\/" in snippet):
        snippet = redact_urls_in_text(snippet)

    if len(snippet) > MAX_CONTEXT_LEN:
        snippet = snippet[: MAX_CONTEXT_LEN - 3] + "..."
    return snippet


def _line_index_from_offset(line_starts: Sequence[int], offset: int) -> int:
    lo = 0
    hi = len(line_starts) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if line_starts[mid] <= offset:
            lo = mid
        else:
            hi = mid - 1
    return lo


def extract_text(
    text: str,
    source: str = "<memory>",
    redact: bool = True,
) -> SourceResult:
    """Extract EtherHiding and Web3 indicators from decoded text."""
    lines = text.splitlines()
    if not lines:
        return SourceResult(name=source, bytes_scanned=len(text.encode("utf-8", "replace")), findings=[])

    # Precompute character offsets of each line for fast offset -> line lookup.
    line_starts: List[int] = []
    pos = 0
    for raw_line in text.splitlines(keepends=True):
        line_starts.append(pos)
        pos += len(raw_line)
    if not line_starts:
        line_starts = [0]

    rpc_findings: List[Finding] = []
    rpc_seen: Set[str] = set()
    rpc_hosts_with_url: Set[str] = set()
    rpc_line_chains: List[Tuple[int, str]] = []

    # Pass 1: RPC endpoints (full URLs first, then bare known RPC hostnames).
    for idx, line in enumerate(lines):
        line_no = idx + 1
        norm_line = line.replace("\\/", "/")
        url_spans: List[Tuple[int, int]] = []

        for match in _URL_RE.finditer(norm_line):
            raw_url = match.group(0).rstrip(".,;:)")
            classified = classify_and_redact_rpc(raw_url, redact=redact)
            if classified is None:
                continue
            display_url, chain_hint, is_private, was_redacted = classified
            url_spans.append((match.start(), match.end()))
            parts = _split_url(display_url)
            if parts is not None:
                rpc_hosts_with_url.add(parts[2])
            if chain_hint:
                rpc_line_chains.append((line_no, chain_hint))
            key = display_url.lower()
            if key in rpc_seen:
                continue
            rpc_seen.add(key)
            ctx = _make_context(lines, idx, min(match.start(), len(line)), min(match.end(), len(line)), redact=redact)
            rpc_findings.append(
                Finding(
                    kind="rpc_endpoint",
                    value=display_url,
                    chain_hint=chain_hint,
                    line=line_no,
                    context=ctx,
                    source=source,
                    private=is_private,
                    redacted=was_redacted,
                )
            )

        def _overlaps_url(start: int, end: int) -> bool:
            for u_start, u_end in url_spans:
                if start < u_end and end > u_start:
                    return True
            return False

        for match in _BARE_PUBLIC_RPC_RE.finditer(norm_line):
            if _overlaps_url(match.start(), match.end()):
                continue
            host = match.group(1).lower()
            chain_hint = PUBLIC_RPC_HOSTS.get(host)
            if chain_hint:
                rpc_line_chains.append((line_no, chain_hint))
            if host in rpc_seen:
                continue
            rpc_seen.add(host)
            ctx = _make_context(lines, idx, min(match.start(), len(line)), min(match.end(), len(line)), redact=redact)
            rpc_findings.append(
                Finding(
                    kind="rpc_endpoint",
                    value=host,
                    chain_hint=chain_hint,
                    line=line_no,
                    context=ctx,
                    source=source,
                    private=False,
                    redacted=False,
                )
            )

        for match in _BARE_PRIVATE_RPC_RE.finditer(norm_line):
            if _overlaps_url(match.start(), match.end()):
                continue
            host = match.group(1).lower()
            chain_hint = _infer_chain_from_parts(host, "", "")
            if chain_hint:
                rpc_line_chains.append((line_no, chain_hint))
            if host in rpc_seen:
                continue
            rpc_seen.add(host)
            ctx = _make_context(lines, idx, min(match.start(), len(line)), min(match.end(), len(line)), redact=redact)
            rpc_findings.append(
                Finding(
                    kind="rpc_endpoint",
                    value=host,
                    chain_hint=chain_hint,
                    line=line_no,
                    context=ctx,
                    source=source,
                    private=True,
                    redacted=False,
                )
            )

    # Drop bare hostnames if the full URL for the same host was already found.
    rpc_findings = [
        f
        for f in rpc_findings
        if "://" in f.value or f.value.lower() not in rpc_hosts_with_url
    ]

    def _chain_hint_for_line(line_no: int) -> Optional[str]:
        if not rpc_line_chains:
            return None
        unique_chains = {c for _, c in rpc_line_chains}
        if len(unique_chains) == 1:
            return next(iter(unique_chains))
        best_chain: Optional[str] = None
        best_dist = 10**9
        for rpc_line, chain in rpc_line_chains:
            dist = abs(rpc_line - line_no)
            if dist < best_dist:
                best_dist = dist
                best_chain = chain
        return best_chain

    # Pass 2: eth_call JSON-RPC objects (normal, JSON-escaped, or multi-line).
    eth_call_findings: List[Finding] = []
    eth_call_seen: Set[Tuple[str, str, str]] = set()
    eth_call_lines_with_pair: Set[int] = set()
    paired_selectors_all: Set[str] = set()
    eth_call_bare_added = False
    eth_call_matches = list(_ETH_CALL_RE.finditer(text))

    for m_idx, match in enumerate(eth_call_matches):
        line_idx = _line_index_from_offset(line_starts, match.start())
        line_no = line_idx + 1
        prev_bound = eth_call_matches[m_idx - 1].end() if m_idx > 0 else 0
        next_bound = (
            eth_call_matches[m_idx + 1].start()
            if m_idx + 1 < len(eth_call_matches)
            else len(text)
        )
        win_start = max(prev_bound, match.start() - 512)
        win_end = min(next_bound, match.end() + 1536)
        left_unesc = _unescape_json_fragment(text[win_start : match.start()])
        right_unesc = _unescape_json_fragment(text[match.start() : win_end])
        fragment = left_unesc + right_unesc
        obj_text = _extract_enclosing_object(fragment, len(left_unesc))

        to_match = _TO_FIELD_RE.search(obj_text) if obj_text else None
        data_match = _DATA_FIELD_RE.search(obj_text) if obj_text else None

        line_offset = match.start() - line_starts[line_idx]
        ctx = _make_context(
            lines,
            line_idx,
            max(0, line_offset),
            min(len(lines[line_idx]), line_offset + len("eth_call")),
            redact=redact,
        )

        if to_match and data_match:
            to_addr = to_match.group(1)
            data_hex = data_match.group(1)
            if not is_valid_evm_address(to_addr[2:]):
                continue
            selector = "0x" + data_hex[2:10].lower()
            selector_name = KNOWN_SELECTORS.get(selector)
            arg_hex = data_hex[10:].lower() or None
            arg_ascii: Optional[str] = None
            if arg_hex and len(arg_hex) >= 64:
                decoded_parts: List[str] = []
                for word_off in range(0, min(len(arg_hex) - (len(arg_hex) % 64), 256), 64):
                    word = arg_hex[word_off : word_off + 64]
                    decoded = decode_bytes32_ascii(word)
                    if decoded is not None:
                        decoded_parts.append(decoded)
                if decoded_parts:
                    arg_ascii = decoded_parts[0] if len(decoded_parts) == 1 else ", ".join(decoded_parts)

            pair_key = (to_addr.lower(), selector, arg_hex or "")
            eth_call_lines_with_pair.add(line_no)
            paired_selectors_all.add(selector)
            if pair_key in eth_call_seen:
                continue
            eth_call_seen.add(pair_key)

            val = f"{to_addr}:{selector}"
            if arg_ascii is not None:
                val = f'{val}("{arg_ascii}")'
            eth_call_findings.append(
                Finding(
                    kind="eth_call",
                    value=val,
                    chain_hint=_chain_hint_for_line(line_no),
                    line=line_no,
                    context=ctx,
                    source=source,
                    to=to_addr,
                    selector=selector,
                    selector_name=selector_name,
                    arg_hex=arg_hex,
                    arg_ascii=arg_ascii,
                )
            )
        elif not eth_call_bare_added and line_no not in eth_call_lines_with_pair:
            eth_call_bare_added = True
            eth_call_findings.append(
                Finding(
                    kind="eth_call",
                    value="eth_call",
                    chain_hint=_chain_hint_for_line(line_no),
                    line=line_no,
                    context=ctx,
                    source=source,
                )
            )

    # Pass 3: EVM addresses, function signatures, and known 4-byte selectors.
    addr_findings: Dict[str, Finding] = {}
    sig_findings: List[Finding] = []
    sig_seen: Set[str] = set()
    sel_findings: List[Finding] = []
    sel_seen: Set[str] = set()

    for idx, line in enumerate(lines):
        line_no = idx + 1

        # EVM addresses
        for match in _EVM_ADDRESS_RE.finditer(line):
            hex_body = match.group(1)
            if not is_valid_evm_address(hex_body):
                continue
            addr = "0x" + hex_body
            key = addr.lower()
            if key not in addr_findings:
                ctx = _make_context(lines, idx, match.start(), match.end(), redact=redact)
                addr_findings[key] = Finding(
                    kind="evm_address",
                    value=addr,
                    chain_hint=_chain_hint_for_line(line_no),
                    line=line_no,
                    context=ctx,
                    source=source,
                )
            elif _has_mixed_case(hex_body) and not _has_mixed_case(addr_findings[key].value[2:]):
                addr_findings[key].value = addr

        # Function signatures -> Keccak-256 selectors
        for match in _FUNC_SIG_RE.finditer(line):
            prefix = line[max(0, match.start() - 10) : match.start()]
            if re.search(r"(?:^|\s)(?:def|func|sub|void|int|bool)\s+$", prefix):
                continue
            if prefix.endswith("->") or prefix.endswith("::"):
                continue
            canon = _canonicalize_signature(match.group(1), match.group(2))
            if canon is None or canon in sig_seen:
                continue
            sig_seen.add(canon)
            sel = function_selector(canon)
            ctx = _make_context(lines, idx, match.start(), match.end(), redact=redact)
            sig_findings.append(
                Finding(
                    kind="function_signature",
                    value=canon,
                    chain_hint=_chain_hint_for_line(line_no),
                    line=line_no,
                    context=ctx,
                    source=source,
                    selector=sel,
                    signature=canon,
                )
            )

        # Standalone known 4-byte selectors (e.g. 6d4ce63c or 0x6d4ce63c)
        for match in _BARE_OR_HEX_SELECTOR_RE.finditer(line):
            sel = "0x" + match.group(1).lower()
            if sel not in KNOWN_SELECTORS:
                continue
            if sel in paired_selectors_all:
                continue
            if sel in sel_seen:
                continue
            sel_seen.add(sel)
            ctx = _make_context(lines, idx, match.start(), match.end(), redact=redact)
            sel_findings.append(
                Finding(
                    kind="selector",
                    value=sel,
                    chain_hint=_chain_hint_for_line(line_no),
                    line=line_no,
                    context=ctx,
                    source=source,
                    selector=sel,
                    signature=KNOWN_SELECTORS[sel],
                )
            )

    all_findings: List[Finding] = (
        list(addr_findings.values())
        + eth_call_findings
        + sig_findings
        + sel_findings
        + rpc_findings
    )
    return SourceResult(
        name=source,
        bytes_scanned=len(text.encode("utf-8", "replace")),
        findings=all_findings,
    )


def decompress_gzip_safe(
    raw: bytes,
    source: str,
    max_gzip_bytes: int = DEFAULT_MAX_GZIP_BYTES,
    max_ratio: float = MAX_GZIP_RATIO,
) -> bytes:
    """Stream-decompress gzip bytes while refusing oversized payloads and gzip bombs."""
    compressed_len = max(len(raw), 1)
    chunks: List[bytes] = []
    total = 0
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as gz:
            while True:
                chunk = gz.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_gzip_bytes:
                    raise GzipBombError(
                        f"{source}: decompressed gzip size exceeds {max_gzip_bytes} byte limit"
                    )
                if total >= GZIP_RATIO_MIN_OUTPUT and (total / compressed_len) > max_ratio:
                    raise GzipBombError(
                        f"{source}: suspicious gzip compression ratio "
                        f"({total / compressed_len:.1f}x); refusing possible gzip bomb"
                    )
                chunks.append(chunk)
    except GzipBombError:
        raise
    except (OSError, EOFError, zlib.error) as exc:
        raise InputError(f"{source}: invalid gzip data: {exc}") from exc
    return b"".join(chunks)


def read_source_text(
    source: str,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_gzip_bytes: int = DEFAULT_MAX_GZIP_BYTES,
) -> Tuple[str, int]:
    """Read text from a file path, .gz file, or '-' (stdin) with strict size caps."""
    if source == "-":
        raw = _read_stdin_bounded(max_bytes)
        if raw[:2] == b"\x1f\x8b":
            raw = decompress_gzip_safe(raw, "stdin", max_gzip_bytes=max_gzip_bytes)
        return raw.decode("utf-8", errors="replace"), len(raw)

    path = Path(source)
    if not path.is_file():
        raise InputError(f"{source}: file not found or not a regular file")

    try:
        file_size = path.stat().st_size
    except OSError as exc:
        raise InputError(f"{source}: cannot stat file: {exc}") from exc

    if file_size > max_bytes:
        raise InputLimitError(
            f"{source}: file size {file_size} exceeds {max_bytes} byte limit"
        )

    chunks: List[bytes] = []
    total = 0
    try:
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise InputLimitError(
                        f"{source}: file read exceeds {max_bytes} byte limit"
                    )
                chunks.append(chunk)
    except InputLimitError:
        raise
    except OSError as exc:
        raise InputError(f"{source}: read failed: {exc}") from exc

    raw = b"".join(chunks)
    if source.lower().endswith(".gz") or raw[:2] == b"\x1f\x8b":
        raw = decompress_gzip_safe(raw, source, max_gzip_bytes=max_gzip_bytes)
    return raw.decode("utf-8", errors="replace"), len(raw)


def _read_stdin_bounded(max_bytes: int) -> bytes:
    chunks: List[bytes] = []
    total = 0
    buf = getattr(sys.stdin, "buffer", None)
    if buf is not None:
        while True:
            chunk = buf.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise InputLimitError(
                    f"stdin: input exceeds {max_bytes} byte limit"
                )
            chunks.append(chunk)
        return b"".join(chunks)

    # Fallback when stdin is replaced by a text stream (for example StringIO).
    while True:
        text_chunk = sys.stdin.read(65536)
        if not text_chunk:
            break
        encoded = text_chunk.encode("utf-8", errors="replace")
        total += len(encoded)
        if total > max_bytes:
            raise InputLimitError(f"stdin: input exceeds {max_bytes} byte limit")
        chunks.append(encoded)
    return b"".join(chunks)


def build_suggested_commands(findings: Sequence[Finding]) -> List[str]:
    """Build suggested read-only eh-inspect commands for addresses with a chain hint."""
    # Map lowercase address -> (selector, safe_key) if a keyed eth_call was seen.
    keyed_calls: Dict[str, Tuple[str, str]] = {}
    for f in findings:
        if (
            f.kind == "eth_call"
            and f.to
            and f.selector
            and f.arg_ascii
            and _SAFE_SHELL_KEY_RE.match(f.arg_ascii)
        ):
            keyed_calls.setdefault(f.to.lower(), (f.selector, f.arg_ascii))

    commands: List[str] = []
    seen_addrs: Set[Tuple[str, str]] = set()
    for f in findings:
        if f.kind != "evm_address" or not f.chain_hint:
            continue
        pair = (f.chain_hint, f.value.lower())
        if pair in seen_addrs:
            continue
        seen_addrs.add(pair)
        cmd = f"python3 tools/eh-inspect.py --chain {f.chain_hint} --history {f.value}"
        keyed = keyed_calls.get(f.value.lower())
        if keyed is not None:
            cmd = f"{cmd} --selector {keyed[0]} --key {keyed[1]}"
        commands.append(cmd)
    return commands


def format_text(
    results: Sequence[SourceResult],
    raw: bool = False,
    redact: bool = True,
) -> str:
    """Format extraction results as grouped plain text."""
    out_blocks: List[str] = []
    for res in results:
        lines: List[str] = []
        lines.append(
            f"Source: {res.name} ({res.bytes_scanned:,} bytes scanned, offline)"
        )

        addrs = [f for f in res.findings if f.kind == "evm_address"]
        hints = [
            f
            for f in res.findings
            if f.kind in ("eth_call", "function_signature", "selector")
        ]
        rpcs = [f for f in res.findings if f.kind == "rpc_endpoint"]

        if not addrs and not hints and not rpcs:
            lines.append("")
            lines.append("No EtherHiding indicators found.")
            out_blocks.append("\n".join(lines))
            continue

        if addrs:
            lines.append("")
            lines.append(f"EVM addresses ({len(addrs)}):")
            for f in addrs:
                ctx_disp = f.context if raw else defang_urls_in_text(f.context)
                meta_parts = [f"line {f.line}"]
                if f.chain_hint:
                    meta_parts.append(f"chain hint: {f.chain_hint}")
                if ctx_disp and ctx_disp != f.value:
                    meta_parts.append(f'near "{ctx_disp}"')
                lines.append(f"  {f.value}  ({', '.join(meta_parts)})")

        if hints:
            lines.append("")
            lines.append(f"JSON-RPC / selector hints ({len(hints)}):")
            for f in hints:
                if f.kind == "eth_call":
                    if f.to and f.selector:
                        label = f"to={f.to} selector={f.selector}"
                        if f.selector_name:
                            label += f" ({f.selector_name})"
                        if f.arg_ascii is not None:
                            label += f' arg="{f.arg_ascii}"'
                        elif f.arg_hex:
                            label += f" arg=0x{f.arg_hex[:16]}..."
                        lines.append(f"  eth_call {label}  (line {f.line})")
                    else:
                        lines.append(f"  method=eth_call  (line {f.line})")
                elif f.kind == "function_signature":
                    lines.append(
                        f'  signature="{f.value}" -> {f.selector}  '
                        f"(line {f.line}, built-in keccak256)"
                    )
                elif f.kind == "selector":
                    sig_note = f" ({f.signature})" if f.signature else ""
                    lines.append(f"  selector={f.value}{sig_note}  (line {f.line})")

        if rpcs:
            pub_count = sum(1 for f in rpcs if not f.private)
            priv_count = sum(1 for f in rpcs if f.private)
            priv_label = f"{priv_count} private"
            if priv_count > 0:
                priv_label += " REDACTED" if redact else " UNREDACTED"
            lines.append("")
            lines.append(f"RPC endpoints ({pub_count} public, {priv_label}):")
            for f in rpcs:
                disp = f.value if raw else defang_url(f.value)
                tag = "[PRIVATE]" if f.private else "[PUBLIC] "
                notes: List[str] = []
                if f.chain_hint:
                    notes.append(f"chain hint: {f.chain_hint}")
                if f.private:
                    if redact:
                        notes.append(
                            "WARNING: private RPC key detected; do not query or publish unredacted"
                        )
                    else:
                        notes.append(
                            "WARNING: private RPC key detected; redaction disabled via --no-redact"
                        )
                suffix = f"  ({'; '.join(notes)})" if notes else ""
                lines.append(f"  {tag} {disp}{suffix}")

        cmds = build_suggested_commands(res.findings)
        if cmds:
            lines.append("")
            lines.append("Next step (read-only):")
            for cmd in cmds:
                lines.append(f"  {cmd}")

        out_blocks.append("\n".join(lines))
    return "\n\n".join(out_blocks) + "\n"


def format_json(results: Sequence[SourceResult]) -> str:
    """Format extraction results as a single JSON document."""
    all_findings = [f for r in results for f in r.findings]
    payload = {
        "sources": [
            {"name": r.name, "bytes_scanned": r.bytes_scanned} for r in results
        ],
        "findings": [f.to_dict() for f in all_findings],
        "summary": {
            "evm_addresses": sum(1 for f in all_findings if f.kind == "evm_address"),
            "eth_calls": sum(1 for f in all_findings if f.kind == "eth_call"),
            "function_signatures": sum(
                1 for f in all_findings if f.kind == "function_signature"
            ),
            "selectors": sum(1 for f in all_findings if f.kind == "selector"),
            "rpc_endpoints_public": sum(
                1 for f in all_findings if f.kind == "rpc_endpoint" and not f.private
            ),
            "rpc_endpoints_private": sum(
                1 for f in all_findings if f.kind == "rpc_endpoint" and f.private
            ),
        },
        "suggested_commands": build_suggested_commands(all_findings),
    }
    return json.dumps(payload, indent=2) + "\n"


def format_jsonl(results: Sequence[SourceResult]) -> str:
    """Format extraction results as one JSON object per finding line."""
    lines: List[str] = []
    for res in results:
        for finding in res.findings:
            lines.append(json.dumps(finding.to_dict(), separators=(",", ":")))
    return ("\n".join(lines) + "\n") if lines else ""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="eh-extract.py",
        description=(
            "Offline extractor for EtherHiding EVM addresses, eth_call payloads, "
            "function selectors, and RPC endpoints."
        ),
    )
    parser.add_argument(
        "inputs",
        nargs="+",
        metavar="FILE",
        help="Input file paths, .gz files, or '-' for stdin.",
    )
    fmt_group = parser.add_mutually_exclusive_group()
    fmt_group.add_argument(
        "--json",
        action="store_true",
        help="Emit one JSON document with summary and findings.",
    )
    fmt_group.add_argument(
        "--jsonl",
        action="store_true",
        help="Emit one JSON object per finding line (pipeable).",
    )
    parser.add_argument(
        "--raw",
        action="store_true",
        help="Disable URL defanging in text output.",
    )
    parser.add_argument(
        "--no-redact",
        action="store_true",
        help="Do not redact private RPC key tokens.",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help=f"Maximum bytes per input file (default: {DEFAULT_MAX_FILE_BYTES}).",
    )
    parser.add_argument(
        "--max-gzip-bytes",
        type=int,
        default=DEFAULT_MAX_GZIP_BYTES,
        help=f"Maximum decompressed gzip bytes (default: {DEFAULT_MAX_GZIP_BYTES}).",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    redact = not args.no_redact
    results: List[SourceResult] = []

    for src in args.inputs:
        label = "stdin" if src == "-" else src
        try:
            text, nbytes = read_source_text(
                src,
                max_bytes=args.max_bytes,
                max_gzip_bytes=args.max_gzip_bytes,
            )
        except InputError as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 2
        res = extract_text(text, source=label, redact=redact)
        res.bytes_scanned = nbytes
        results.append(res)

    if args.json:
        sys.stdout.write(format_json(results))
    elif args.jsonl:
        sys.stdout.write(format_jsonl(results))
    else:
        sys.stdout.write(format_text(results, raw=args.raw, redact=redact))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
