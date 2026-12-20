#!/usr/bin/env python3
"""eh-inspect: Read-only EtherHiding smart contract inspector.

Inspects EVM smart contracts over public JSON-RPC without paid explorer API
keys. Walks runtime bytecode opcodes to extract real PUSH4 function selectors
(skipping PUSH1..PUSH32 immediate data and trailing Solidity CBOR metadata),
hashes bytecode, reads the solc version, probes selectors via eth_call with
safe ABI decoding, inspects the owner wallet, compares contracts, and binary-
searches archive RPC blocks for deployment and value rotation history.

Safety properties:
- Read-only JSON-RPC method allowlist only; never signs or sends transactions.
- Never contacts URLs, domains, or IPs extracted from on-chain data.
- Defangs URLs, domains, and IPv4 addresses by default (--raw opts out).
- Strips ANSI/OSC terminal escapes and control characters from chain text.
- Rate limits requests (default 4 req/s) with exponential backoff on HTTP 429
  and a hard RPC call cap (default 200, configurable with --max-calls).
- Refuses --rpc URLs that look like private keyed endpoints unless
  --allow-private-rpc is passed.

Exit codes:
- 0: success
- 1: runtime, network, RPC, or cap error
- 2: invalid CLI usage or refused private RPC URL

JSON output schema (--json):
{
  "schema_version": "1.0",
  "mode": "inspect" | "compare",
  "defanged": true | false,
  "chain": {
    "preset": "base" | null,
    "name": "Base Mainnet",
    "chain_id": 8453,
    "native_symbol": "ETH",
    "rpc": "https://mainnet.base.org",
    "head_block": 73055491,
    "head_timestamp": "2026-12-20T21:17:53Z"
  },
  "contract": {
    "address": "0x...",
    "bytecode_size": 3014,
    "bytecode_sha256": "...",
    "code_end": 2961,
    "solc_version": "0.8.36" | null,
    "selectors": ["0x..."],
    "probes": [
      {
        "selector": "0xc5754813",
        "name": "panelAddress()" | null,
        "calldata": "0xc5754813",
        "key": null | "collector",
        "key_hex": null | "0x...",
        "status": "ok" | "reverted" | "error",
        "error": null | "...",
        "raw_hex": "0x...",
        "decoded_type": "string" | "bytes" | "address" | "uint256" | "bool" | "empty" | "raw" | null,
        "value": "wxxs://..." | 123 | true | null,
        "warning": null | "..."
      }
    ],
    "owner": {
      "address": "0x...",
      "nonce": 2,
      "balance_wei": "74880000000000",
      "balance_eth": "0.00007488"
    } | null,
    "history": {
      "available": true | false,
      "unavailable_reason": null | "history unavailable: RPC node is not archive",
      "from_block": 69000000,
      "to_block": 73055491,
      "deployment": {
        "block": 69543943 | null,
        "timestamp": "2026-12-12T18:12:44Z" | null,
        "existed_before_from_block": false,
        "tx_hash": "0x..." | null,
        "deployer": "0x..." | null
      },
      "events": [
        {
          "kind": "DEPLOY" | "INITIAL" | "UPDATE",
          "block": 70421173,
          "timestamp": "2026-12-14T18:56:50Z",
          "selector": "0xc5754813",
          "name": "panelAddress()" | null,
          "calldata": "0xc5754813",
          "decoded_type": "string",
          "value": "wxxs://...",
          "tx_hash": "0x..." | null,
          "tx_from": "0x..." | null,
          "tx_selector": "0x3011d25c" | null
        }
      ],
      "warnings": ["..."]
    } | null
  },
  "compare": {
    "contract": { ... same shape as "contract" ... },
    "same_bytecode": true | false,
    "same_solc": true | false,
    "same_owner": true | false | null,
    "shared_selectors": ["0x..."],
    "only_primary_selectors": ["0x..."],
    "only_compare_selectors": ["0x..."]
  } | null,
  "stats": {
    "rpc_calls": 66,
    "max_calls": 200,
    "elapsed_seconds": 5.29
  }
}
"""

from __future__ import annotations

import argparse
import datetime
import decimal
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

SCHEMA_VERSION = "1.0"
DEFAULT_RATE_LIMIT = 4.0
DEFAULT_MAX_CALLS = 200
DEFAULT_LOOKBACK_DAYS = 30
MAX_CHANGES_PER_GETTER = 20
MAX_RECEIPT_PROBES = 12
HTTP_TIMEOUT_SECONDS = 20
MAX_429_RETRIES = 4
BASE_429_BACKOFF = 0.5

RPC_METHOD_ALLOWLIST = frozenset(
    {
        "eth_chainId",
        "eth_blockNumber",
        "eth_getCode",
        "eth_call",
        "eth_getTransactionCount",
        "eth_getBalance",
        "eth_getBlockByNumber",
        "eth_getTransactionReceipt",
    }
)

CHAIN_PRESETS: Dict[str, Dict[str, Any]] = {
    "base": {
        "name": "Base Mainnet",
        "chain_id": 8453,
        "rpc": "https://mainnet.base.org",
        "native_symbol": "ETH",
        "block_time": 2.0,
    },
    "bsc": {
        "name": "BNB Smart Chain",
        "chain_id": 56,
        "rpc": "https://bsc-rpc.publicnode.com",
        "native_symbol": "BNB",
        "block_time": 3.0,
    },
    "polygon": {
        "name": "Polygon PoS",
        "chain_id": 137,
        "rpc": "https://polygon-bor-rpc.publicnode.com",
        "native_symbol": "POL",
        "block_time": 2.0,
    },
    "eth": {
        "name": "Ethereum Mainnet",
        "chain_id": 1,
        "rpc": "https://ethereum-rpc.publicnode.com",
        "native_symbol": "ETH",
        "block_time": 12.0,
    },
    "arb": {
        "name": "Arbitrum One",
        "chain_id": 42161,
        "rpc": "https://arb1.arbitrum.io/rpc",
        "native_symbol": "ETH",
        "block_time": 0.25,
    },
    "op": {
        "name": "OP Mainnet",
        "chain_id": 10,
        "rpc": "https://mainnet.optimism.io",
        "native_symbol": "ETH",
        "block_time": 2.0,
    },
}

CHAIN_BY_ID: Dict[int, Tuple[str, Dict[str, Any]]] = {
    info["chain_id"]: (key, info) for key, info in CHAIN_PRESETS.items()
}

KNOWN_SELECTORS: Dict[str, str] = {
    "0x01ffc9a7": "supportsInterface(bytes4)",
    "0x06fdde03": "name()",
    "0x18160ddd": "totalSupply()",
    "0x313ce567": "decimals()",
    "0x3659cfe6": "upgradeTo(address)",
    "0x54fd4d50": "version()",
    "0x5c60da1b": "implementation()",
    "0x5c975abb": "paused()",
    "0x6352211e": "ownerOf(uint256)",
    "0x6d4ce63c": "get()",
    "0x70a08231": "balanceOf(address)",
    "0x715018a6": "renounceOwnership()",
    "0x79ba5097": "acceptOwnership()",
    "0x893d20e8": "getOwner()",
    "0x8da5cb5b": "owner()",
    "0x8eaa6ac0": "unknown keyed getter (bytes32 key, seen in Cogni Cleaner)",
    "0x95d89b41": "symbol()",
    "0xc5754813": "panelAddress()",
    "0xc87b56dd": "tokenURI(uint256)",
    "0xe30c3978": "pendingOwner()",
    "0xe8a3d485": "contractURI()",
    "0xf2fde38b": "transferOwnership(address)",
    "0xf851a440": "admin()",
}

OWNER_SELECTORS = ("0x8da5cb5b", "0x893d20e8")
ADDRESS_SELECTORS = frozenset(
    {"0x8da5cb5b", "0x893d20e8", "0xe30c3978", "0xf851a440", "0x5c60da1b"}
)
BOOL_SELECTORS = frozenset({"0x5c975abb"})
UINT_SELECTORS = frozenset({"0x313ce567", "0x18160ddd"})
NON_SELECTOR_PUSH4 = frozenset(
    {"0x00000000", "0xffffffff", "0x08c379a0", "0x4e487b71"}
)

PRIVATE_QUERY_PARAMS = frozenset(
    {
        "apikey",
        "api_key",
        "api-key",
        "key",
        "token",
        "auth",
        "secret",
        "access_token",
        "project_id",
        "projectid",
    }
)

PRIVATE_PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]{20,}$")
ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
SELECTOR_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{8})$")

# Terminal escape and control character stripping patterns.
ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
ANSI_SINGLE_RE = re.compile(r"\x1b[@-Z\\-_]")
BIDI_AND_CTRL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)

# Defanging patterns.
URL_RE = re.compile(
    r"(?i)\b(https?|wss?)://([^\s/\"'<>\]\)]+)([^\s\"'<>]*)"
)
IPV4_RE = re.compile(
    r"(?<![0-9.])\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b(?![0-9.])"
)
DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9_.\[])\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,24})\b(?![A-Za-z0-9_.\]])"
)

NON_ARCHIVE_PHRASES = (
    "missing trie node",
    "pruned",
    "archive node",
    "state is not available",
    "header not found",
    "historical state",
    "old data not available",
    "distance to target block exceeds",
    "ancient block",
    "trie node",
    "block state not found",
    "state not found",
    "no state available",
)


class UsageError(Exception):
    """Raised for invalid CLI arguments or refused private RPC URLs (exit 2)."""


class InspectError(Exception):
    """Raised for runtime, network, or RPC failures (exit 1)."""


class RPCMethodNotAllowedError(InspectError):
    """Raised when a caller attempts an RPC method outside the read-only allowlist."""


class RPCCallLimitError(InspectError):
    """Raised when the per-run RPC call cap is exceeded."""


class RPCNodeError(InspectError):
    """Raised when the JSON-RPC endpoint returns a JSON-RPC error object."""

    def __init__(self, code: Any, message: str, data: Any = None) -> None:
        self.code = code
        self.rpc_message = message
        self.data = data
        super().__init__(f"RPC error {code}: {message}")


def normalize_address(raw: str, label: str = "contract address") -> str:
    """Validate an EVM address and return its original trimmed 0x form."""
    value = raw.strip()
    if not ADDR_RE.match(value):
        raise UsageError(
            f"Invalid {label} {raw!r}: expected 0x followed by 40 hex characters."
        )
    return value


def normalize_selector(raw: str) -> str:
    """Validate a 4-byte function selector and return lowercase 0xXXXXXXXX."""
    match = SELECTOR_RE.match(raw.strip())
    if not match:
        raise UsageError(
            f"Invalid selector {raw!r}: expected 4 bytes in hex (e.g. 0xc5754813)."
        )
    return "0x" + match.group(1).lower()


def encode_key_bytes32(key: Optional[str], key_hex: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """Encode --key or --key-hex into a 64-char hex bytes32 argument (no 0x prefix).

    Returns (hex_arg_without_0x, canonical_key_hex_with_0x).
    """
    if key is not None and key_hex is not None:
        raise UsageError("Pass either --key or --key-hex, not both.")
    if key is not None:
        raw_bytes = key.encode("utf-8")
        if len(raw_bytes) > 32:
            raise UsageError(
                f"--key is {len(raw_bytes)} UTF-8 bytes; maximum for bytes32 is 32 bytes."
            )
        padded = raw_bytes.ljust(32, b"\x00").hex()
        return padded, "0x" + padded
    if key_hex is not None:
        text = key_hex.strip()
        if text.startswith(("0x", "0X")):
            text = text[2:]
        if not text or len(text) % 2 != 0 or len(text) > 64:
            raise UsageError(
                "--key-hex must be non-empty even-length hex up to 64 hex characters (32 bytes)."
            )
        try:
            raw_bytes = bytes.fromhex(text)
        except ValueError as exc:
            raise UsageError(f"Invalid --key-hex value: {exc}") from exc
        padded = raw_bytes.ljust(32, b"\x00").hex()
        return padded, "0x" + padded
    return None, None


def check_rpc_url(url: str, allow_private: bool = False) -> str:
    """Validate an RPC URL and reject private keyed endpoints unless opted in."""
    cleaned = url.strip()
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise UsageError(
            f"Invalid --rpc URL {url!r}: expected an http:// or https:// URL."
        )
    if allow_private:
        return cleaned

    if parsed.username or parsed.password:
        raise UsageError(
            "Refusing --rpc URL with embedded credentials. "
            "Pass --allow-private-rpc if you intentionally want to query this endpoint."
        )

    query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    for param_name, _ in query_pairs:
        if param_name.lower() in PRIVATE_QUERY_PARAMS:
            raise UsageError(
                f"Refusing --rpc URL containing private query parameter {param_name!r}. "
                "Do not call an attacker's private RPC token. "
                "Pass --allow-private-rpc to override."
            )

    for segment in parsed.path.split("/"):
        if not segment:
            continue
        if (
            PRIVATE_PATH_SEGMENT_RE.match(segment)
            and sum(ch.isalnum() for ch in segment) >= 20
        ):
            raise UsageError(
                "Refusing --rpc URL that looks like a private keyed endpoint "
                "(path segment has 20+ alphanumeric characters). "
                "Do not call an attacker's private RPC token. "
                "Pass --allow-private-rpc to override."
            )

    return cleaned


def sanitize_chain_text(text: str) -> str:
    """Strip ANSI/OSC terminal escapes, C0/C1 control chars, and BiDi overrides."""
    cleaned = ANSI_OSC_RE.sub("", text)
    cleaned = ANSI_CSI_RE.sub("", cleaned)
    cleaned = ANSI_SINGLE_RE.sub("", cleaned)
    cleaned = BIDI_AND_CTRL_RE.sub("", cleaned)
    return cleaned


def _defang_scheme(scheme: str) -> str:
    low = scheme.lower()
    if low == "http":
        return "hxxp"
    if low == "https":
        return "hxxps"
    if low == "ws":
        return "wx"
    if low == "wss":
        return "wxxs"
    return low


def _defang_non_url_segment(segment: str) -> str:
    def _dot_replace(match: re.Match[str]) -> str:
        return match.group(0).replace(".", "[.]")

    step1 = IPV4_RE.sub(_dot_replace, segment)
    return DOMAIN_RE.sub(_dot_replace, step1)


def defang_text(text: str) -> str:
    """Defang URLs (http/https/ws/wss), hostnames, and IPv4 addresses."""
    parts: List[str] = []
    last_end = 0
    for match in URL_RE.finditer(text):
        parts.append(_defang_non_url_segment(text[last_end : match.start()]))
        scheme = _defang_scheme(match.group(1))
        authority = match.group(2)
        rest = match.group(3)
        if "@" in authority:
            userinfo, hostport = authority.rsplit("@", 1)
            defanged_auth = f"{userinfo}@{hostport.replace('.', '[.]')}"
        else:
            defanged_auth = authority.replace(".", "[.]")
        parts.append(f"{scheme}://{defanged_auth}{rest}")
        last_end = match.end()
    parts.append(_defang_non_url_segment(text[last_end:]))
    return "".join(parts)


def format_chain_string(text: str, raw: bool = False) -> str:
    """Sanitize chain text and defang it unless --raw is enabled."""
    safe = sanitize_chain_text(text)
    return safe if raw else defang_text(safe)


def is_non_archive_error(exc: Exception) -> bool:
    """Return True if an RPC error indicates the node does not serve archive state."""
    if not isinstance(exc, RPCNodeError):
        return False
    msg = (exc.rpc_message or "").lower()
    if "revert" in msg:
        return False
    return any(phrase in msg for phrase in NON_ARCHIVE_PHRASES)


def format_timestamp(ts: Optional[int]) -> Optional[str]:
    """Convert a UNIX timestamp to an ISO-8601 UTC string."""
    if ts is None:
        return None
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def format_wei_to_eth(wei: int) -> str:
    """Format wei as a decimal ETH string with 8 fractional digits."""
    quant = decimal.Decimal(wei) / decimal.Decimal(10**18)
    return f"{quant:.8f}"


class RPCClient:
    """Read-only JSON-RPC client with allowlist, rate limit, 429 backoff, and call cap."""

    def __init__(
        self,
        url: str,
        *,
        rate_limit: float = DEFAULT_RATE_LIMIT,
        max_calls: int = DEFAULT_MAX_CALLS,
        timeout: float = HTTP_TIMEOUT_SECONDS,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self.url = url
        self.rate_limit = rate_limit
        self.max_calls = max_calls
        self.timeout = timeout
        self._sleep = sleep_fn
        self._clock = clock_fn
        self._min_interval = (1.0 / rate_limit) if rate_limit > 0 else 0.0
        self._last_request_at: Optional[float] = None
        self._req_id = 0
        self.call_count = 0

    def _pace(self) -> None:
        if self._min_interval <= 0:
            return
        now = self._clock()
        if self._last_request_at is not None:
            elapsed = now - self._last_request_at
            if elapsed < self._min_interval:
                self._sleep(self._min_interval - elapsed)
        self._last_request_at = self._clock()

    def call(self, method: str, params: Sequence[Any]) -> Any:
        """Issue one allowlisted JSON-RPC request."""
        if method not in RPC_METHOD_ALLOWLIST:
            raise RPCMethodNotAllowedError(
                f"RPC method {method!r} is not in the read-only allowlist."
            )

        self._req_id += 1
        payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": self._req_id,
                "method": method,
                "params": list(params),
            }
        ).encode("utf-8")

        attempt = 0
        while True:
            if self.call_count >= self.max_calls:
                raise RPCCallLimitError(
                    f"RPC call limit reached ({self.max_calls} calls). "
                    "Increase --max-calls or narrow --from-block."
                )
            self._pace()
            self.call_count += 1

            req = urllib.request.Request(
                self.url,
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": "eh-inspect/1.0",
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    body = resp.read()
            except urllib.error.HTTPError as exc:
                if exc.code == 429 and attempt < MAX_429_RETRIES:
                    retry_after = exc.headers.get("Retry-After") if exc.headers else None
                    delay = BASE_429_BACKOFF * (2**attempt)
                    if retry_after is not None:
                        try:
                            delay = max(delay, float(retry_after))
                        except ValueError:
                            pass
                    attempt += 1
                    self._sleep(delay)
                    continue
                raise InspectError(f"HTTP {exc.code} from RPC {self.url}: {exc.reason}") from exc
            except urllib.error.URLError as exc:
                raise InspectError(f"Network error contacting RPC {self.url}: {exc.reason}") from exc
            except OSError as exc:
                raise InspectError(f"I/O error contacting RPC {self.url}: {exc}") from exc

            try:
                parsed = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise InspectError(f"Invalid JSON from RPC {self.url}: {exc}") from exc

            if not isinstance(parsed, dict):
                raise InspectError(f"Unexpected JSON-RPC response type: {type(parsed).__name__}")

            if "error" in parsed and parsed["error"] is not None:
                err = parsed["error"]
                if isinstance(err, dict):
                    raise RPCNodeError(
                        err.get("code"),
                        str(err.get("message", "unknown RPC error")),
                        err.get("data"),
                    )
                raise RPCNodeError(None, str(err))

            if "result" not in parsed:
                raise InspectError("JSON-RPC response missing 'result' field.")
            return parsed["result"]


def _cbor_read_length(data: bytes, offset: int, addl: int) -> Tuple[int, int]:
    if addl < 24:
        return addl, offset
    if addl == 24:
        if offset + 1 > len(data):
            raise ValueError("truncated cbor uint8")
        return data[offset], offset + 1
    if addl == 25:
        if offset + 2 > len(data):
            raise ValueError("truncated cbor uint16")
        return int.from_bytes(data[offset : offset + 2], "big"), offset + 2
    if addl == 26:
        if offset + 4 > len(data):
            raise ValueError("truncated cbor uint32")
        return int.from_bytes(data[offset : offset + 4], "big"), offset + 4
    if addl == 27:
        if offset + 8 > len(data):
            raise ValueError("truncated cbor uint64")
        return int.from_bytes(data[offset : offset + 8], "big"), offset + 8
    raise ValueError("unsupported cbor additional info")


def _cbor_decode_item(data: bytes, offset: int, depth: int = 0) -> Tuple[Any, int]:
    if depth > 16 or offset >= len(data):
        raise ValueError("invalid cbor item")
    initial = data[offset]
    major = initial >> 5
    addl = initial & 0x1F
    offset += 1

    if major == 0:
        return _cbor_read_length(data, offset, addl)
    if major == 1:
        val, offset = _cbor_read_length(data, offset, addl)
        return -1 - val, offset
    if major == 2:
        length, offset = _cbor_read_length(data, offset, addl)
        if offset + length > len(data):
            raise ValueError("truncated cbor bytes")
        return data[offset : offset + length], offset + length
    if major == 3:
        length, offset = _cbor_read_length(data, offset, addl)
        if offset + length > len(data):
            raise ValueError("truncated cbor text")
        return data[offset : offset + length].decode("utf-8"), offset + length
    if major == 4:
        length, offset = _cbor_read_length(data, offset, addl)
        items = []
        for _ in range(length):
            item, offset = _cbor_decode_item(data, offset, depth + 1)
            items.append(item)
        return items, offset
    if major == 5:
        length, offset = _cbor_read_length(data, offset, addl)
        mapping: Dict[Any, Any] = {}
        for _ in range(length):
            k, offset = _cbor_decode_item(data, offset, depth + 1)
            v, offset = _cbor_decode_item(data, offset, depth + 1)
            mapping[k] = v
        return mapping, offset
    if major == 7:
        if addl == 20:
            return False, offset
        if addl == 21:
            return True, offset
        if addl == 22:
            return None, offset
    raise ValueError(f"unsupported cbor major type {major}")


def extract_cbor_metadata(bytecode: bytes) -> Tuple[int, Optional[str], Optional[Dict[str, Any]]]:
    """Parse trailing Solidity CBOR metadata if present.

    Returns (code_end_offset, solc_version, metadata_dict).
    If no valid trailing CBOR map is found, code_end_offset equals len(bytecode).
    """
    n = len(bytecode)
    if n < 4:
        return n, None, None

    meta_len = int.from_bytes(bytecode[-2:], "big")
    if meta_len < 2 or meta_len > n - 2:
        return n, None, None

    meta_start = n - 2 - meta_len
    meta_bytes = bytecode[meta_start : n - 2]
    try:
        decoded, consumed = _cbor_decode_item(meta_bytes, 0)
    except (ValueError, UnicodeDecodeError):
        return n, None, None

    if consumed != meta_len or not isinstance(decoded, dict) or not decoded:
        return n, None, None
    if not all(isinstance(k, str) for k in decoded):
        return n, None, None

    solc_version: Optional[str] = None
    solc_raw = decoded.get("solc")
    if isinstance(solc_raw, bytes) and len(solc_raw) == 3:
        solc_version = f"{solc_raw[0]}.{solc_raw[1]}.{solc_raw[2]}"
    elif isinstance(solc_raw, str) and solc_raw.strip():
        solc_version = sanitize_chain_text(solc_raw.strip())

    return meta_start, solc_version, decoded


def extract_selectors(bytecode: bytes) -> Tuple[List[str], Optional[str], int]:
    """Walk EVM runtime bytecode opcodes to find real PUSH4 function selectors.

    Skips PUSH1..PUSH32 immediate operands and trailing Solidity CBOR metadata.
    Prefers PUSH4 opcodes followed by dispatcher comparisons (EQ, or DUP1/DUP2/SWAP1 + EQ)
    and falls back to non-sentinel PUSH4 immediates when no dispatcher EQ is present.

    Returns (sorted_selectors, solc_version, code_end).
    """
    code_end, solc_version, _ = extract_cbor_metadata(bytecode)
    dispatch_selectors: set[str] = set()
    all_push4: set[str] = set()

    i = 0
    while i < code_end:
        op = bytecode[i]
        if 0x60 <= op <= 0x7F:
            push_size = op - 0x5F
            if op == 0x63 and i + 5 <= code_end:
                sel = "0x" + bytecode[i + 1 : i + 5].hex()
                nxt = i + 5
                is_dispatch = False
                if nxt < code_end:
                    op1 = bytecode[nxt]
                    if op1 == 0x14:
                        is_dispatch = True
                    elif (
                        op1 in (0x80, 0x81, 0x90)
                        and nxt + 1 < code_end
                        and bytecode[nxt + 1] == 0x14
                    ):
                        is_dispatch = True
                if sel not in NON_SELECTOR_PUSH4:
                    all_push4.add(sel)
                    if is_dispatch:
                        dispatch_selectors.add(sel)
            i += 1 + push_size
        else:
            i += 1

    chosen = dispatch_selectors if dispatch_selectors else all_push4
    return sorted(chosen), solc_version, code_end


def _looks_like_utf8_text(raw: bytes) -> Optional[str]:
    if not raw:
        return ""
    if b"\x00" in raw:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    stripped = sanitize_chain_text(decoded)
    if not stripped:
        return None
    printable = sum(1 for ch in stripped if ch.isprintable())
    if printable / len(stripped) < 0.85:
        return None
    return decoded


def decode_abi_return(
    hex_data: str,
    *,
    selector: Optional[str] = None,
    raw: bool = False,
) -> Dict[str, Any]:
    """Safely decode an eth_call return blob into a typed value dict."""
    text = (hex_data or "").strip()
    if text in ("", "0x", "0X"):
        return {
            "decoded_type": "empty",
            "value": "",
            "raw_hex": "0x",
            "warning": None,
        }

    hex_body = text[2:] if text.startswith(("0x", "0X")) else text
    canonical_hex = "0x" + hex_body.lower()
    if len(hex_body) % 2 != 0:
        return {
            "decoded_type": "raw",
            "value": canonical_hex,
            "raw_hex": canonical_hex,
            "warning": "malformed ABI return: odd-length hex",
        }
    try:
        data = bytes.fromhex(hex_body)
    except ValueError:
        return {
            "decoded_type": "raw",
            "value": canonical_hex,
            "raw_hex": canonical_hex,
            "warning": "malformed ABI return: invalid hex",
        }

    if len(data) < 32:
        return {
            "decoded_type": "raw",
            "value": canonical_hex,
            "raw_hex": canonical_hex,
            "warning": f"truncated ABI return ({len(data)} bytes)",
        }

    # Check single dynamic ABI return (string or bytes): offset == 32.
    if len(data) >= 64:
        offset = int.from_bytes(data[0:32], "big")
        if offset == 32:
            length = int.from_bytes(data[32:64], "big")
            payload_end = 64 + length
            if payload_end > len(data):
                return {
                    "decoded_type": "raw",
                    "value": canonical_hex,
                    "raw_hex": canonical_hex,
                    "warning": (
                        f"truncated dynamic ABI payload "
                        f"(declared {length} bytes, got {len(data) - 64})"
                    ),
                }
            payload = data[64:payload_end]
            utf8_text = _looks_like_utf8_text(payload)
            if utf8_text is not None:
                return {
                    "decoded_type": "string",
                    "value": format_chain_string(utf8_text, raw=raw),
                    "raw_hex": canonical_hex,
                    "warning": None,
                }
            return {
                "decoded_type": "bytes",
                "value": "0x" + payload.hex(),
                "raw_hex": canonical_hex,
                "warning": None,
            }

    # Single 32-byte word: address, bool, or uint256.
    if len(data) == 32:
        word_int = int.from_bytes(data, "big")
        if selector in ADDRESS_SELECTORS and data[:12] == b"\x00" * 12:
            return {
                "decoded_type": "address",
                "value": "0x" + data[12:].hex(),
                "raw_hex": canonical_hex,
                "warning": None,
            }
        if selector in BOOL_SELECTORS and word_int in (0, 1):
            return {
                "decoded_type": "bool",
                "value": bool(word_int),
                "raw_hex": canonical_hex,
                "warning": None,
            }
        if selector in UINT_SELECTORS:
            return {
                "decoded_type": "uint256",
                "value": word_int,
                "raw_hex": canonical_hex,
                "warning": None,
            }
        # Heuristic: 12 leading zero bytes and at least one non-zero byte in
        # the top 4 bytes of the 20-byte address window (distinguishes EVM
        # addresses from small integers, timestamps, and uint128 values).
        if data[:12] == b"\x00" * 12 and any(data[12:16]):
            return {
                "decoded_type": "address",
                "value": "0x" + data[12:].hex(),
                "raw_hex": canonical_hex,
                "warning": None,
            }
        return {
            "decoded_type": "uint256",
            "value": word_int,
            "raw_hex": canonical_hex,
            "warning": None,
        }

    # Non-standard multi-word return: return hex safely without crashing.
    return {
        "decoded_type": "bytes",
        "value": canonical_hex,
        "raw_hex": canonical_hex,
        "warning": f"unstructured {len(data)}-byte ABI return",
    }


def _hex_to_int(value: Any, label: str) -> int:
    if isinstance(value, int):
        return value
    if not isinstance(value, str):
        raise InspectError(f"Expected hex integer for {label}, got {type(value).__name__}")
    try:
        return int(value, 16)
    except ValueError as exc:
        raise InspectError(f"Invalid hex integer for {label}: {value!r}") from exc


def _hex_to_bytes(value: Any, label: str) -> bytes:
    if not isinstance(value, str):
        raise InspectError(f"Expected hex string for {label}, got {type(value).__name__}")
    body = value[2:] if value.startswith(("0x", "0X")) else value
    if len(body) % 2 != 0:
        raise InspectError(f"Odd-length hex string for {label}")
    try:
        return bytes.fromhex(body)
    except ValueError as exc:
        raise InspectError(f"Invalid hex string for {label}: {exc}") from exc


def _block_tag(block_num: int) -> str:
    return hex(block_num)


def probe_call(
    client: RPCClient,
    address: str,
    selector: str,
    *,
    key: Optional[str] = None,
    key_hex_arg: Optional[str] = None,
    key_hex_canonical: Optional[str] = None,
    block_tag: str = "latest",
    raw: bool = False,
) -> Dict[str, Any]:
    """Execute one eth_call probe for a selector and decode the reply."""
    calldata = selector + (key_hex_arg or "")
    name = KNOWN_SELECTORS.get(selector)
    try:
        res_hex = client.call("eth_call", [{"to": address, "data": calldata}, block_tag])
    except RPCNodeError as exc:
        if is_non_archive_error(exc):
            raise
        msg = sanitize_chain_text(exc.rpc_message or "execution reverted")
        status = "reverted" if "revert" in msg.lower() else "error"
        return {
            "selector": selector,
            "name": name,
            "calldata": calldata,
            "key": key,
            "key_hex": key_hex_canonical,
            "status": status,
            "error": msg,
            "raw_hex": None,
            "decoded_type": None,
            "value": None,
            "warning": None,
        }

    decoded = decode_abi_return(str(res_hex or "0x"), selector=selector, raw=raw)
    return {
        "selector": selector,
        "name": name,
        "calldata": calldata,
        "key": key,
        "key_hex": key_hex_canonical,
        "status": "ok",
        "error": None,
        "raw_hex": decoded["raw_hex"],
        "decoded_type": decoded["decoded_type"],
        "value": decoded["value"],
        "warning": decoded["warning"],
    }


def _get_block(
    client: RPCClient,
    block_num: int,
    full_tx: bool,
    cache: Dict[Tuple[int, bool], Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    key = (block_num, full_tx)
    if key in cache:
        return cache[key]
    if not full_tx and (block_num, True) in cache:
        return cache[(block_num, True)]
    block = client.call("eth_getBlockByNumber", [_block_tag(block_num), full_tx])
    if isinstance(block, dict):
        cache[key] = block
        return block
    return None


def _get_block_timestamp(
    client: RPCClient,
    block_num: int,
    block_cache: Dict[Tuple[int, bool], Dict[str, Any]],
) -> Optional[int]:
    blk = _get_block(client, block_num, False, block_cache)
    if not blk or "timestamp" not in blk:
        return None
    return _hex_to_int(blk["timestamp"], "block.timestamp")


def _estimate_from_block(
    client: RPCClient,
    head_block: int,
    head_ts: Optional[int],
    fallback_block_time: float,
    block_cache: Dict[Tuple[int, bool], Dict[str, Any]],
) -> int:
    """Estimate the block number ~30 days before head."""
    lookback_seconds = DEFAULT_LOOKBACK_DAYS * 86400
    block_time = fallback_block_time

    sample_span = min(10000, head_block)
    if head_ts is not None and sample_span >= 10:
        try:
            older_ts = _get_block_timestamp(client, head_block - sample_span, block_cache)
            if older_ts is not None and head_ts > older_ts:
                measured = (head_ts - older_ts) / float(sample_span)
                if 0.05 <= measured <= 600.0:
                    block_time = measured
        except RPCNodeError:
            pass

    est_blocks = int(lookback_seconds / block_time)
    return max(0, head_block - est_blocks)


def _has_code_at(client: RPCClient, address: str, block_num: int) -> bool:
    code = client.call("eth_getCode", [address, _block_tag(block_num)])
    return isinstance(code, str) and code not in ("", "0x", "0X")


def _find_deployment_block(
    client: RPCClient,
    address: str,
    low_block: int,
    head_block: int,
) -> Tuple[Optional[int], bool]:
    """Binary-search for the first block with non-empty code for address.

    Returns (deploy_block, existed_before_from_block).
    """
    if _has_code_at(client, address, low_block):
        if low_block == 0:
            return 0, False
        return None, True

    lo = low_block
    hi = head_block
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if _has_code_at(client, address, mid):
            hi = mid
        else:
            lo = mid
    return hi, False


def _find_deploy_tx(
    client: RPCClient,
    address: str,
    deploy_block: int,
    block_cache: Dict[Tuple[int, bool], Dict[str, Any]],
) -> Tuple[Optional[str], Optional[str], Optional[int]]:
    """Find deployment tx hash, deployer address, and block timestamp."""
    blk = _get_block(client, deploy_block, True, block_cache)
    if not blk:
        return None, None, None
    ts = _hex_to_int(blk["timestamp"], "block.timestamp") if "timestamp" in blk else None
    txs = blk.get("transactions")
    if not isinstance(txs, list):
        return None, None, ts

    target_low = address.lower()
    receipt_checks = 0
    for tx in txs:
        if not isinstance(tx, dict):
            continue
        if tx.get("to") is not None:
            continue
        tx_hash = tx.get("hash")
        tx_from = tx.get("from")
        if not isinstance(tx_hash, str):
            continue
        # Direct match if node includes creates/contractAddress on tx object.
        creates = tx.get("creates") or tx.get("contractAddress")
        if isinstance(creates, str) and creates.lower() == target_low:
            return tx_hash, tx_from if isinstance(tx_from, str) else None, ts
        if receipt_checks >= MAX_RECEIPT_PROBES:
            continue
        receipt_checks += 1
        try:
            receipt = client.call("eth_getTransactionReceipt", [tx_hash])
        except RPCNodeError:
            continue
        if isinstance(receipt, dict):
            created_addr = receipt.get("contractAddress")
            if isinstance(created_addr, str) and created_addr.lower() == target_low:
                return tx_hash, tx_from if isinstance(tx_from, str) else None, ts
    return None, None, ts


def _find_change_tx(
    client: RPCClient,
    address: str,
    change_block: int,
    block_cache: Dict[Tuple[int, bool], Dict[str, Any]],
) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[int]]:
    """Find the transaction in change_block with to == address."""
    blk = _get_block(client, change_block, True, block_cache)
    if not blk:
        return None, None, None, None
    ts = _hex_to_int(blk["timestamp"], "block.timestamp") if "timestamp" in blk else None
    txs = blk.get("transactions")
    if not isinstance(txs, list):
        return None, None, None, ts

    target_low = address.lower()
    for tx in txs:
        if not isinstance(tx, dict):
            continue
        tx_to = tx.get("to")
        if isinstance(tx_to, str) and tx_to.lower() == target_low:
            tx_hash = tx.get("hash") if isinstance(tx.get("hash"), str) else None
            tx_from = tx.get("from") if isinstance(tx.get("from"), str) else None
            tx_input = tx.get("input") or tx.get("data")
            tx_sel = None
            if isinstance(tx_input, str) and tx_input.startswith(("0x", "0X")) and len(tx_input) >= 10:
                tx_sel = "0x" + tx_input[2:10].lower()
            return tx_hash, tx_from, tx_sel, ts
    return None, None, None, ts


def _raw_call_at(
    client: RPCClient,
    address: str,
    calldata: str,
    block_num: int,
    cache: Dict[Tuple[str, int], Optional[str]],
) -> Optional[str]:
    """Run eth_call at block_num, returning lowercase hex or None on revert."""
    key = (calldata, block_num)
    if key in cache:
        return cache[key]
    try:
        res = client.call("eth_call", [{"to": address, "data": calldata}, _block_tag(block_num)])
    except RPCNodeError as exc:
        if is_non_archive_error(exc):
            raise
        cache[key] = None
        return None
    val = str(res or "0x").lower()
    cache[key] = val
    return val


def _find_getter_changes(
    client: RPCClient,
    address: str,
    calldata: str,
    start_block: int,
    head_block: int,
    head_raw_hex: str,
    call_cache: Dict[Tuple[str, int], Optional[str]],
) -> Tuple[Optional[str], List[Tuple[int, Optional[str]]], Optional[str]]:
    """Binary-search for every block in (start_block, head_block] where calldata changes.

    Returns (start_raw_hex, [(change_block, new_raw_hex), ...], warning).
    """
    start_val = _raw_call_at(client, address, calldata, start_block, call_cache)
    head_norm = head_raw_hex.lower()
    call_cache[(calldata, head_block)] = head_norm

    if start_val == head_norm or start_block >= head_block:
        return start_val, [], None

    changes: List[Tuple[int, Optional[str]]] = []
    warning: Optional[str] = None
    cur_block = start_block
    cur_val = start_val
    consecutive_single_blocks = 0

    while cur_block < head_block and cur_val != head_norm:
        if len(changes) >= MAX_CHANGES_PER_GETTER:
            warning = (
                f"stopped tracking {calldata[:10]} after {MAX_CHANGES_PER_GETTER} changes"
            )
            break
        lo = cur_block
        hi = head_block
        while lo + 1 < hi:
            mid = (lo + hi) // 2
            mid_val = _raw_call_at(client, address, calldata, mid, call_cache)
            if mid_val == cur_val:
                lo = mid
            else:
                hi = mid
        new_val = _raw_call_at(client, address, calldata, hi, call_cache)
        changes.append((hi, new_val))
        if hi == cur_block + 1:
            consecutive_single_blocks += 1
            if consecutive_single_blocks >= 4:
                warning = (
                    f"stopped tracking {calldata[:10]}: value changes every block"
                )
                break
        else:
            consecutive_single_blocks = 0
        cur_block = hi
        cur_val = new_val

    return start_val, changes, warning


def inspect_history(
    client: RPCClient,
    address: str,
    probes: List[Dict[str, Any]],
    head_block: int,
    head_ts: Optional[int],
    from_block_override: Optional[int],
    fallback_block_time: float,
    block_cache: Dict[Tuple[int, bool], Dict[str, Any]],
    *,
    raw: bool = False,
) -> Dict[str, Any]:
    """Trace contract deployment and getter value changes using archive RPC."""
    if from_block_override is not None:
        from_block = max(0, min(from_block_override, head_block))
    else:
        from_block = _estimate_from_block(
            client, head_block, head_ts, fallback_block_time, block_cache
        )

    warnings: List[str] = []
    try:
        deploy_block, existed_before = _find_deployment_block(
            client, address, from_block, head_block
        )

        deploy_tx: Optional[str] = None
        deployer: Optional[str] = None
        deploy_ts: Optional[int] = None
        if deploy_block is not None:
            deploy_tx, deployer, deploy_ts = _find_deploy_tx(
                client, address, deploy_block, block_cache
            )
            if deploy_ts is None:
                deploy_ts = _get_block_timestamp(client, deploy_block, block_cache)

        search_start = deploy_block if deploy_block is not None else from_block
        start_ts = (
            deploy_ts
            if deploy_block is not None
            else _get_block_timestamp(client, search_start, block_cache)
        )

        call_cache: Dict[Tuple[str, int], Optional[str]] = {}
        events: List[Dict[str, Any]] = []

        decodable_probes = [
            p
            for p in probes
            if p["status"] == "ok"
            and p["decoded_type"] not in (None, "empty")
            and p["raw_hex"] is not None
        ]

        for probe in decodable_probes:
            selector = probe["selector"]
            calldata = probe["calldata"]
            start_raw, changes, warn = _find_getter_changes(
                client,
                address,
                calldata,
                search_start,
                head_block,
                probe["raw_hex"],
                call_cache,
            )
            if warn:
                warnings.append(warn)

            if start_raw is not None:
                start_decoded = decode_abi_return(start_raw, selector=selector, raw=raw)
                events.append(
                    {
                        "kind": "DEPLOY" if deploy_block is not None else "INITIAL",
                        "block": search_start,
                        "timestamp": format_timestamp(start_ts),
                        "selector": selector,
                        "name": probe["name"],
                        "calldata": calldata,
                        "decoded_type": start_decoded["decoded_type"],
                        "value": start_decoded["value"],
                        "tx_hash": deploy_tx if deploy_block is not None else None,
                        "tx_from": deployer if deploy_block is not None else None,
                        "tx_selector": None,
                    }
                )

            for change_block, new_raw in changes:
                tx_hash, tx_from, tx_sel, change_ts = _find_change_tx(
                    client, address, change_block, block_cache
                )
                if change_ts is None:
                    change_ts = _get_block_timestamp(client, change_block, block_cache)
                if new_raw is not None:
                    new_decoded = decode_abi_return(new_raw, selector=selector, raw=raw)
                    dec_type = new_decoded["decoded_type"]
                    dec_val = new_decoded["value"]
                else:
                    dec_type = "reverted"
                    dec_val = None
                events.append(
                    {
                        "kind": "UPDATE",
                        "block": change_block,
                        "timestamp": format_timestamp(change_ts),
                        "selector": selector,
                        "name": probe["name"],
                        "calldata": calldata,
                        "decoded_type": dec_type,
                        "value": dec_val,
                        "tx_hash": tx_hash,
                        "tx_from": tx_from,
                        "tx_selector": tx_sel,
                    }
                )

        events.sort(
            key=lambda ev: (
                ev["block"],
                0 if ev["kind"] in ("DEPLOY", "INITIAL") else 1,
                ev["selector"],
            )
        )

        return {
            "available": True,
            "unavailable_reason": None,
            "from_block": from_block,
            "to_block": head_block,
            "deployment": {
                "block": deploy_block,
                "timestamp": format_timestamp(deploy_ts),
                "existed_before_from_block": existed_before,
                "tx_hash": deploy_tx,
                "deployer": deployer,
            },
            "events": events,
            "warnings": warnings,
        }
    except RPCNodeError as exc:
        if is_non_archive_error(exc):
            return {
                "available": False,
                "unavailable_reason": "history unavailable: RPC node is not archive",
                "from_block": from_block,
                "to_block": head_block,
                "deployment": None,
                "events": [],
                "warnings": [],
            }
        raise


def inspect_contract(
    client: RPCClient,
    address: str,
    *,
    head_block: int,
    head_ts: Optional[int],
    fallback_block_time: float,
    block_cache: Dict[Tuple[int, bool], Dict[str, Any]],
    explicit_selectors: Sequence[str] = (),
    key: Optional[str] = None,
    key_hex_arg: Optional[str] = None,
    key_hex_canonical: Optional[str] = None,
    include_history: bool = False,
    from_block: Optional[int] = None,
    raw: bool = False,
) -> Dict[str, Any]:
    """Inspect one smart contract address and return structured results."""
    code_hex = client.call("eth_getCode", [address, "latest"])
    bytecode = _hex_to_bytes(code_hex, "eth_getCode")
    if not bytecode:
        raise InspectError(
            f"No contract bytecode found at {address} (address is an EOA or self-destructed)."
        )

    bytecode_sha256 = hashlib.sha256(bytecode).hexdigest()
    discovered_selectors, solc_version, code_end = extract_selectors(bytecode)

    probes: List[Dict[str, Any]] = []
    if explicit_selectors:
        for sel in explicit_selectors:
            probes.append(
                probe_call(
                    client,
                    address,
                    sel,
                    key=key,
                    key_hex_arg=key_hex_arg,
                    key_hex_canonical=key_hex_canonical,
                    raw=raw,
                )
            )
    else:
        for sel in discovered_selectors:
            probes.append(probe_call(client, address, sel, raw=raw))
        if key_hex_arg is not None:
            keyed_targets = [
                p["selector"] for p in probes if p["status"] != "ok"
            ]
            if "0x8eaa6ac0" in discovered_selectors and "0x8eaa6ac0" not in keyed_targets:
                keyed_targets.append("0x8eaa6ac0")
            for sel in keyed_targets:
                probes.append(
                    probe_call(
                        client,
                        address,
                        sel,
                        key=key,
                        key_hex_arg=key_hex_arg,
                        key_hex_canonical=key_hex_canonical,
                        raw=raw,
                    )
                )

    owner_addr: Optional[str] = None
    for probe in probes:
        if (
            probe["selector"] in OWNER_SELECTORS
            and probe["status"] == "ok"
            and probe["decoded_type"] == "address"
            and isinstance(probe["value"], str)
        ):
            owner_addr = probe["value"]
            break

    # If --selector omitted owner() but contract bytecode has owner(), query it.
    if owner_addr is None and explicit_selectors:
        for candidate in OWNER_SELECTORS:
            if candidate in discovered_selectors and candidate not in explicit_selectors:
                owner_probe = probe_call(client, address, candidate, raw=raw)
                if (
                    owner_probe["status"] == "ok"
                    and owner_probe["decoded_type"] == "address"
                    and isinstance(owner_probe["value"], str)
                ):
                    owner_addr = owner_probe["value"]
                    break

    owner_info: Optional[Dict[str, Any]] = None
    if owner_addr is not None:
        nonce_hex = client.call("eth_getTransactionCount", [owner_addr, "latest"])
        bal_hex = client.call("eth_getBalance", [owner_addr, "latest"])
        nonce = _hex_to_int(nonce_hex, "owner nonce")
        bal_wei = _hex_to_int(bal_hex, "owner balance")
        owner_info = {
            "address": owner_addr,
            "nonce": nonce,
            "balance_wei": str(bal_wei),
            "balance_eth": format_wei_to_eth(bal_wei),
        }

    history_info: Optional[Dict[str, Any]] = None
    if include_history:
        history_info = inspect_history(
            client,
            address,
            probes,
            head_block,
            head_ts,
            from_block,
            fallback_block_time,
            block_cache,
            raw=raw,
        )

    return {
        "address": address,
        "bytecode_size": len(bytecode),
        "bytecode_sha256": bytecode_sha256,
        "code_end": code_end,
        "solc_version": solc_version,
        "selectors": discovered_selectors,
        "probes": probes,
        "owner": owner_info,
        "history": history_info,
    }


def _format_probe_result(probe: Dict[str, Any]) -> str:
    if probe["status"] == "ok":
        dtype = probe["decoded_type"]
        val = probe["value"]
        warn = f" [warn: {probe['warning']}]" if probe.get("warning") else ""
        if dtype == "empty":
            return f"(empty){warn}"
        return f"({dtype}) {val}{warn}"
    err = probe.get("error") or probe["status"]
    if probe["status"] == "reverted":
        return f"reverted ({err})"
    return f"error ({err})"


def _format_contract_lines(
    contract: Dict[str, Any],
    native_symbol: str,
    header_label: str = "Contract",
) -> List[str]:
    lines: List[str] = []
    lines.append(f"{header_label}:     {contract['address']}")
    lines.append(
        f"Bytecode:     {contract['bytecode_size']} bytes | "
        f"sha256={contract['bytecode_sha256']}"
    )
    solc_text = f"solc {contract['solc_version']}" if contract["solc_version"] else "unknown"
    lines.append(f"Compiler:     {solc_text}")
    lines.append("")

    probes = contract["probes"]
    lines.append("Function selectors (opcode walk, eth_call probes):")
    if not probes:
        lines.append("  (none discovered)")
    else:
        for probe in probes:
            name = probe["name"] or "unknown"
            key_note = ""
            if probe.get("key") is not None:
                key_note = f" [key={probe['key']!r}]"
            elif probe.get("key_hex") is not None:
                key_note = f" [key={probe['key_hex']}]"
            label = f"{name}{key_note}"
            lines.append(
                f"  {probe['selector']}  {label:<28}  {_format_probe_result(probe)}"
            )

    history = contract.get("history")
    if history is not None:
        lines.append("")
        if not history["available"]:
            lines.append(history["unavailable_reason"])
        else:
            dep = history["deployment"]
            lines.append("Deployment (archive RPC binary search, no explorer key):")
            if dep["block"] is not None:
                ts_part = f" ({dep['timestamp']})" if dep["timestamp"] else ""
                lines.append(f"  block:      {dep['block']}{ts_part}")
                if dep["tx_hash"]:
                    lines.append(f"  tx:         {dep['tx_hash']}")
                if dep["deployer"]:
                    lines.append(f"  deployer:   {dep['deployer']}")
            elif dep["existed_before_from_block"]:
                lines.append(
                    f"  status:     deployed before lookback block {history['from_block']} "
                    "(use --from-block to search earlier)"
                )

    owner = contract.get("owner")
    if owner is not None:
        lines.append("")
        lines.append(f"Owner wallet: {owner['address']}")
        lines.append(f"  nonce:      {owner['nonce']} outbound tx(s)")
        lines.append(f"  balance:    {owner['balance_eth']} {native_symbol}")

    if history is not None and history["available"]:
        lines.append("")
        lines.append("On-chain value history (archive RPC binary search):")
        events = history["events"]
        if not events:
            lines.append("  (no decodable getter values recorded)")
        else:
            for ev in events:
                ts_label = ev["timestamp"] or "unknown-time"
                fn_label = f" ({ev['name']})" if ev["name"] else ""
                if ev["kind"] == "UPDATE":
                    tx_parts = []
                    if ev["tx_hash"]:
                        tx_parts.append(f"tx={ev['tx_hash']}")
                    if ev["tx_from"]:
                        tx_parts.append(f"from={ev['tx_from']}")
                    if ev["tx_selector"]:
                        tx_parts.append(f"sel={ev['tx_selector']}")
                    tx_info = ("  " + " ".join(tx_parts)) if tx_parts else ""
                    lines.append(
                        f"  [{ts_label}] block {ev['block']}  UPDATE{tx_info}"
                    )
                    lines.append(
                        f"      {ev['selector']}{fn_label} = {ev['value']}"
                    )
                else:
                    lines.append(
                        f"  [{ts_label}] block {ev['block']}  {ev['kind']:<7} "
                        f"{ev['selector']}{fn_label} = {ev['value']}"
                    )
        for warn in history.get("warnings", []):
            lines.append(f"  warning: {warn}")

    return lines


def format_text_report(report: Dict[str, Any]) -> str:
    """Render the inspection or comparison report as plain text."""
    chain = report["chain"]
    lines: List[str] = [
        f"Chain:        {chain['name']} (chain_id={chain['chain_id']})",
        f"RPC:          {chain['rpc']}",
    ]
    ts_part = f" ({chain['head_timestamp']})" if chain.get("head_timestamp") else ""
    lines.append(f"Head block:   {chain['head_block']}{ts_part}")

    lines.extend(
        _format_contract_lines(report["contract"], chain["native_symbol"], "Contract")
    )

    compare = report.get("compare")
    if compare is not None:
        lines.append("")
        lines.append("=== Comparison Contract ===")
        lines.extend(
            _format_contract_lines(
                compare["contract"], chain["native_symbol"], "Compare"
            )
        )
        lines.append("")
        lines.append("Comparison summary:")
        lines.append(
            f"  bytecode match:   {'yes' if compare['same_bytecode'] else 'no'}"
        )
        lines.append(
            f"  solc match:       {'yes' if compare['same_solc'] else 'no'}"
        )
        same_owner = compare["same_owner"]
        owner_str = "unknown" if same_owner is None else ("yes" if same_owner else "no")
        lines.append(f"  owner match:      {owner_str}")
        lines.append(
            f"  shared selectors: {len(compare['shared_selectors'])} "
            f"({', '.join(compare['shared_selectors']) or 'none'})"
        )
        lines.append(
            f"  only primary:     {', '.join(compare['only_primary_selectors']) or 'none'}"
        )
        lines.append(
            f"  only compare:     {', '.join(compare['only_compare_selectors']) or 'none'}"
        )

    stats = report["stats"]
    lines.append("")
    lines.append(
        f"Completed in {stats['elapsed_seconds']:.2f}s "
        f"({stats['rpc_calls']} read-only RPC calls, 0 explorer API calls, 0 attacker contacts)."
    )
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser with examples for every mode."""
    epilog = (
        "Examples:\n"
        "  Basic inspection:\n"
        "    python3 tools/eh-inspect.py --chain base 0x57a006595189f5444bAbEeda1E9BD91EA1A541C7\n"
        "  Archive history (deployment and C2 rotations):\n"
        "    python3 tools/eh-inspect.py --chain base --history 0x57a006595189f5444bAbEeda1E9BD91EA1A541C7\n"
        "  Keyed bytes32 getter probe:\n"
        "    python3 tools/eh-inspect.py --chain polygon --selector 0x8eaa6ac0 --key collector 0xb5a3db644aad5124b17BF96c3782D5d7623b89fD\n"
        "  Compare two contracts:\n"
        "    python3 tools/eh-inspect.py --chain base 0x57a006595189f5444bAbEeda1E9BD91EA1A541C7 --compare 0x3a14F98B59581eCbd7fab3B542280519fd1CA411\n"
        "  JSON output against a custom public RPC:\n"
        "    python3 tools/eh-inspect.py --rpc https://base-rpc.publicnode.com --json 0x57a006595189f5444bAbEeda1E9BD91EA1A541C7\n"
    )
    parser = argparse.ArgumentParser(
        prog="eh-inspect.py",
        description=(
            "Read-only EtherHiding smart contract inspector over public JSON-RPC. "
            "Defangs extracted URLs, domains, and IPs by default."
        ),
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "address",
        help="Target EVM contract address (0x followed by 40 hex characters).",
    )
    parser.add_argument(
        "--chain",
        choices=sorted(CHAIN_PRESETS.keys()),
        help="Chain preset with built-in public RPC default.",
    )
    parser.add_argument(
        "--rpc",
        help="Custom HTTP(S) JSON-RPC endpoint URL (overrides --chain default RPC).",
    )
    parser.add_argument(
        "--allow-private-rpc",
        action="store_true",
        help="Allow --rpc URLs that look like private or API-keyed endpoints.",
    )
    parser.add_argument(
        "--compare",
        metavar="ADDR2",
        help="Compare primary contract bytecode, selectors, and owner against a second address.",
    )
    parser.add_argument(
        "--selector",
        action="append",
        default=[],
        help="Probe a specific 4-byte function selector (repeatable, e.g. 0x8eaa6ac0).",
    )
    parser.add_argument(
        "--key",
        help="UTF-8 string argument encoded as right-zero-padded bytes32 for keyed getters.",
    )
    parser.add_argument(
        "--key-hex",
        help="Hex bytes argument (up to 32 bytes) right-zero-padded to bytes32 for keyed getters.",
    )
    parser.add_argument(
        "--history",
        action="store_true",
        help="Binary-search archive RPC blocks for deployment and getter value changes.",
    )
    parser.add_argument(
        "--from-block",
        type=int,
        default=None,
        help="Starting block number for --history (default: ~30 days before head).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON report to stdout.",
    )
    parser.add_argument(
        "--raw",
        action="store_true",
        help="Disable URL, domain, and IP defanging (control chars are still stripped).",
    )
    parser.add_argument(
        "--max-calls",
        type=int,
        default=DEFAULT_MAX_CALLS,
        help=f"Hard cap on RPC requests per run (default: {DEFAULT_MAX_CALLS}).",
    )
    parser.add_argument(
        "--rate-limit",
        type=float,
        default=DEFAULT_RATE_LIMIT,
        help=f"Maximum RPC requests per second (default: {DEFAULT_RATE_LIMIT}).",
    )
    return parser


def run_inspection(
    args: argparse.Namespace,
    *,
    client: Optional[RPCClient] = None,
) -> Dict[str, Any]:
    """Validate arguments, query RPC, and build the structured report dict."""
    started = time.monotonic()

    if not args.chain and not args.rpc:
        raise UsageError("Specify either --chain <preset> or --rpc <url>.")
    if args.max_calls <= 0:
        raise UsageError("--max-calls must be a positive integer.")
    if args.rate_limit < 0:
        raise UsageError("--rate-limit must be zero or positive.")
    if args.from_block is not None and args.from_block < 0:
        raise UsageError("--from-block must be zero or positive.")

    address = normalize_address(args.address, "contract address")
    compare_addr = (
        normalize_address(args.compare, "--compare address")
        if args.compare is not None
        else None
    )
    explicit_selectors = [normalize_selector(s) for s in args.selector]
    key_hex_arg, key_hex_canonical = encode_key_bytes32(args.key, args.key_hex)

    preset_info = CHAIN_PRESETS[args.chain] if args.chain else None
    rpc_url = args.rpc if args.rpc else preset_info["rpc"]  # type: ignore[index]
    rpc_url = check_rpc_url(rpc_url, allow_private=args.allow_private_rpc)

    rpc_client = client or RPCClient(
        rpc_url,
        rate_limit=args.rate_limit,
        max_calls=args.max_calls,
    )

    chain_id = _hex_to_int(rpc_client.call("eth_chainId", []), "eth_chainId")
    head_block = _hex_to_int(rpc_client.call("eth_blockNumber", []), "eth_blockNumber")

    block_cache: Dict[Tuple[int, bool], Dict[str, Any]] = {}
    head_ts = _get_block_timestamp(rpc_client, head_block, block_cache)

    resolved_preset = args.chain
    if preset_info is not None:
        chain_name = preset_info["name"]
        native_symbol = preset_info["native_symbol"]
        fallback_block_time = preset_info["block_time"]
    elif chain_id in CHAIN_BY_ID:
        resolved_preset, info = CHAIN_BY_ID[chain_id]
        chain_name = info["name"]
        native_symbol = info["native_symbol"]
        fallback_block_time = info["block_time"]
    else:
        chain_name = f"EVM Chain {chain_id}"
        native_symbol = "ETH"
        fallback_block_time = 2.0

    primary = inspect_contract(
        rpc_client,
        address,
        head_block=head_block,
        head_ts=head_ts,
        fallback_block_time=fallback_block_time,
        block_cache=block_cache,
        explicit_selectors=explicit_selectors,
        key=args.key,
        key_hex_arg=key_hex_arg,
        key_hex_canonical=key_hex_canonical,
        include_history=args.history,
        from_block=args.from_block,
        raw=args.raw,
    )

    compare_block: Optional[Dict[str, Any]] = None
    if compare_addr is not None:
        secondary = inspect_contract(
            rpc_client,
            compare_addr,
            head_block=head_block,
            head_ts=head_ts,
            fallback_block_time=fallback_block_time,
            block_cache=block_cache,
            explicit_selectors=explicit_selectors,
            key=args.key,
            key_hex_arg=key_hex_arg,
            key_hex_canonical=key_hex_canonical,
            include_history=args.history,
            from_block=args.from_block,
            raw=args.raw,
        )
        p_sels = set(primary["selectors"])
        s_sels = set(secondary["selectors"])
        p_owner = primary["owner"]["address"].lower() if primary["owner"] else None
        s_owner = secondary["owner"]["address"].lower() if secondary["owner"] else None
        same_owner: Optional[bool]
        if p_owner is None or s_owner is None:
            same_owner = None
        else:
            same_owner = p_owner == s_owner
        compare_block = {
            "contract": secondary,
            "same_bytecode": primary["bytecode_sha256"] == secondary["bytecode_sha256"],
            "same_solc": primary["solc_version"] == secondary["solc_version"],
            "same_owner": same_owner,
            "shared_selectors": sorted(p_sels & s_sels),
            "only_primary_selectors": sorted(p_sels - s_sels),
            "only_compare_selectors": sorted(s_sels - p_sels),
        }

    elapsed = round(time.monotonic() - started, 2)
    return {
        "schema_version": SCHEMA_VERSION,
        "mode": "compare" if compare_block is not None else "inspect",
        "defanged": not args.raw,
        "chain": {
            "preset": resolved_preset,
            "name": chain_name,
            "chain_id": chain_id,
            "native_symbol": native_symbol,
            "rpc": rpc_url,
            "head_block": head_block,
            "head_timestamp": format_timestamp(head_ts),
        },
        "contract": primary,
        "compare": compare_block,
        "stats": {
            "rpc_calls": rpc_client.call_count,
            "max_calls": rpc_client.max_calls,
            "elapsed_seconds": elapsed,
        },
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint returning process exit code (0 ok, 1 error, 2 bad usage)."""
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        report = run_inspection(args)
    except UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except InspectError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_text_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
