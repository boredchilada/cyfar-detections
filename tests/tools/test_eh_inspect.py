"""Offline unit and stub-RPC tests for tools/eh-inspect.py."""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import http.server
import importlib.util
import io
import json
import pathlib
import sys
import threading
import unittest
from typing import Any, Dict, List, Optional, Tuple


TOOL_PATH = pathlib.Path(__file__).resolve().parents[2] / "tools" / "eh-inspect.py"


def _load_tool_module():
    spec = importlib.util.spec_from_file_location("eh_inspect", TOOL_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["eh_inspect"] = module
    spec.loader.exec_module(module)
    return module


eh_inspect = _load_tool_module()

# Real Paladin Loader fixture values from the tools proposal.
PALADIN_CONTRACT = "0x57a006595189f5444bAbEeda1E9BD91EA1A541C7"
PALADIN_COMPARE = "0x3a14F98B59581eCbd7fab3B542280519fd1CA411"
PALADIN_OWNER = "0x66c2a7f91bc02b9db68a3288c4839ce26a8c5c18"
PALADIN_DEPLOY_BLOCK = 69543943
PALADIN_CHANGE_BLOCK = 70421173
PALADIN_HEAD_BLOCK = 73055491
PALADIN_DEPLOY_TX = "0x4f6ffbe25460dad92917e4fa61531772d17691c5fd9b7ea7c0cc1a1475aef0f5"
PALADIN_CHANGE_TX = "0x39af150529c93f79caf1f85ed21bdf599aa78cc1a850f737a24e211885ae3b4c"
PALADIN_URL_INITIAL = "wss://paladin-panel.global.ssl.fastly.net/ws/agent"
PALADIN_URL_UPDATED = "wss://192.162.199.220.sslip.io/ws/agent"


def _utc_ts(year: int, month: int, day: int, hour: int, minute: int, second: int) -> int:
    return int(
        datetime.datetime(
            year, month, day, hour, minute, second, tzinfo=datetime.timezone.utc
        ).timestamp()
    )


TS_DEPLOY = _utc_ts(2026, 12, 12, 18, 12, 44)
TS_CHANGE = _utc_ts(2026, 12, 14, 18, 56, 50)
TS_HEAD = _utc_ts(2026, 12, 20, 21, 17, 53)


def abi_encode_bytes(raw: bytes) -> str:
    """ABI-encode a single dynamic string/bytes return value."""
    offset = (32).to_bytes(32, "big")
    length = len(raw).to_bytes(32, "big")
    pad_len = (32 - (len(raw) % 32)) % 32
    return "0x" + (offset + length + raw + (b"\x00" * pad_len)).hex()


def abi_encode_string(text: str) -> str:
    return abi_encode_bytes(text.encode("utf-8"))


def abi_encode_address(addr: str) -> str:
    body = addr[2:] if addr.startswith(("0x", "0X")) else addr
    return "0x" + ("00" * 12) + body.lower()


def abi_encode_uint256(value: int) -> str:
    return "0x" + value.to_bytes(32, "big").hex()


def build_solc_cbor_metadata(
    solc_version: Tuple[int, int, int] = (0, 8, 36),
    ipfs_bytes: Optional[bytes] = None,
) -> bytes:
    """Build valid Solidity trailing CBOR metadata plus 2-byte length suffix."""
    if ipfs_bytes is None:
        # Embed a fake PUSH4 0xbaadf00d + EQ inside the 34-byte IPFS digest.
        ipfs_bytes = b"\x12\x20" + b"\x63\xba\xad\xf0\x0d\x14" + (b"\xaa" * 26)
    assert len(ipfs_bytes) == 34
    cbor = (
        b"\xa2"
        + b"\x64ipfs"
        + b"\x58\x22"
        + ipfs_bytes
        + b"\x64solc"
        + b"\x43"
        + bytes(solc_version)
    )
    return cbor + len(cbor).to_bytes(2, "big")


def build_paladin_bytecode() -> bytes:
    """Build synthetic EVM bytecode with real selectors, fake PUSH4 data, and CBOR."""
    code = bytearray()
    # Dispatcher checks for the four real Paladin selectors.
    for sel_hex in ("3011d25c", "8da5cb5b", "c5754813", "f2fde38b"):
        code += b"\x80"  # DUP1
        code += b"\x63" + bytes.fromhex(sel_hex)  # PUSH4 <sel>
        code += b"\x14"  # EQ
        code += b"\x61\x00\x80"  # PUSH2 0x0080
        code += b"\x57"  # JUMPI
    # Fake 0x63 PUSH4 + EQ inside a PUSH32 immediate (must be skipped).
    fake_push32 = b"\x00\x63\xde\xad\xbe\xef\x14" + (b"\x00" * 25)
    code += b"\x7f" + fake_push32
    # Fake 0x63 inside a PUSH5 immediate (must be skipped).
    code += b"\x64\x63\xca\xfe\xba\xbe"
    # Fake 0x63 as immediate of PUSH1 followed by 4 bytes (must be skipped).
    code += b"\x60\x63\x11\x22\x33\x44\x14"
    # Standard Solidity Error(string) and Panic(uint256) selectors (not user functions).
    code += b"\x63\x08\xc3\x79\xa0\x50"
    code += b"\x63\x4e\x48\x7b\x71\x50"
    code += b"\x00"  # STOP
    code += build_solc_cbor_metadata((0, 8, 36))
    return bytes(code)


class StubRPCState:
    """In-memory blockchain state for the offline stub JSON-RPC server."""

    def __init__(self) -> None:
        self.chain_id: int = 8453
        self.head_block: int = PALADIN_HEAD_BLOCK
        self.head_timestamp: int = TS_HEAD
        self.block_time: int = 2
        self.non_archive: bool = False
        self.fail_429_remaining: int = 0
        self.retry_after_header: Optional[str] = "0"
        self.contracts: Dict[str, Tuple[int, bytes]] = {}
        # (addr_low, calldata_low) -> sorted list of (start_block, result_hex_or_None_for_revert)
        self.calls: Dict[Tuple[str, str], List[Tuple[int, Optional[str]]]] = {}
        self.balances: Dict[str, int] = {}
        self.nonces: Dict[str, int] = {}
        self.blocks: Dict[int, Dict[str, Any]] = {}
        self.receipts: Dict[str, Dict[str, Any]] = {}
        self.recorded_requests: List[Dict[str, Any]] = []

    def add_contract(self, address: str, deploy_block: int, bytecode: bytes) -> None:
        self.contracts[address.lower()] = (deploy_block, bytecode)

    def set_call_timeline(
        self,
        address: str,
        calldata: str,
        timeline: List[Tuple[int, Optional[str]]],
    ) -> None:
        self.calls[(address.lower(), calldata.lower())] = sorted(
            timeline, key=lambda item: item[0]
        )

    def _resolve_block_num(self, tag: Any) -> int:
        if tag in ("latest", "safe", "finalized", "pending", None):
            return self.head_block
        if isinstance(tag, str):
            return int(tag, 16)
        return int(tag)

    def handle_rpc(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        req_id = payload.get("id", 1)
        method = payload.get("method", "")
        params = payload.get("params", [])
        self.recorded_requests.append({"method": method, "params": params})

        if method == "eth_chainId":
            return {"jsonrpc": "2.0", "id": req_id, "result": hex(self.chain_id)}

        if method == "eth_blockNumber":
            return {"jsonrpc": "2.0", "id": req_id, "result": hex(self.head_block)}

        if method == "eth_getCode":
            addr = str(params[0]).lower()
            blk = self._resolve_block_num(params[1] if len(params) > 1 else "latest")
            if self.non_archive and blk < self.head_block:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32000,
                        "message": "missing trie node (state pruned)",
                    },
                }
            entry = self.contracts.get(addr)
            if entry is None or blk < entry[0]:
                return {"jsonrpc": "2.0", "id": req_id, "result": "0x"}
            return {"jsonrpc": "2.0", "id": req_id, "result": "0x" + entry[1].hex()}

        if method == "eth_call":
            call_obj = params[0]
            addr = str(call_obj.get("to", "")).lower()
            data = str(call_obj.get("data", "0x")).lower()
            blk = self._resolve_block_num(params[1] if len(params) > 1 else "latest")
            if self.non_archive and blk < self.head_block:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32000,
                        "message": "missing trie node (state pruned)",
                    },
                }
            timeline = self.calls.get((addr, data))
            if not timeline:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": 3, "message": "execution reverted"},
                }
            chosen: Optional[str] = None
            found = False
            for start_blk, val in timeline:
                if blk >= start_blk:
                    chosen = val
                    found = True
                else:
                    break
            if not found or chosen is None:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": 3, "message": "execution reverted"},
                }
            return {"jsonrpc": "2.0", "id": req_id, "result": chosen}

        if method == "eth_getTransactionCount":
            addr = str(params[0]).lower()
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": hex(self.nonces.get(addr, 0)),
            }

        if method == "eth_getBalance":
            addr = str(params[0]).lower()
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": hex(self.balances.get(addr, 0)),
            }

        if method == "eth_getBlockByNumber":
            blk = self._resolve_block_num(params[0])
            full_tx = bool(params[1]) if len(params) > 1 else False
            custom = self.blocks.get(blk)
            if custom is not None:
                ts = custom["timestamp"]
                raw_txs = custom.get("transactions", [])
            else:
                ts = max(0, self.head_timestamp - (self.head_block - blk) * self.block_time)
                raw_txs = []
            tx_out = raw_txs if full_tx else [t.get("hash") for t in raw_txs]
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "number": hex(blk),
                    "timestamp": hex(ts),
                    "transactions": tx_out,
                },
            }

        if method == "eth_getTransactionReceipt":
            tx_hash = str(params[0]).lower()
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": self.receipts.get(tx_hash),
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method {method} not found"},
        }


class StubRPCServer:
    """Context manager running an offline 127.0.0.1 HTTP JSON-RPC stub."""

    def __init__(self, state: StubRPCState) -> None:
        self.state = state
        self._server: Optional[http.server.HTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.url: str = ""

    def __enter__(self) -> "StubRPCServer":
        state = self.state

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length)
                if state.fail_429_remaining > 0:
                    state.fail_429_remaining -= 1
                    self.send_response(429)
                    if state.retry_after_header is not None:
                        self.send_header("Retry-After", state.retry_after_header)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error":"rate limited"}')
                    return
                payload = json.loads(raw_body.decode("utf-8"))
                resp = state.handle_rpc(payload)
                encoded = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

        self._server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{port}/"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)


def make_paladin_state() -> StubRPCState:
    """Populate a StubRPCState matching the Paladin Loader Base contract fixture."""
    state = StubRPCState()
    bytecode = build_paladin_bytecode()
    state.add_contract(PALADIN_CONTRACT, PALADIN_DEPLOY_BLOCK, bytecode)
    state.set_call_timeline(
        PALADIN_CONTRACT,
        "0x8da5cb5b",
        [(PALADIN_DEPLOY_BLOCK, abi_encode_address(PALADIN_OWNER))],
    )
    state.set_call_timeline(
        PALADIN_CONTRACT,
        "0xc5754813",
        [
            (PALADIN_DEPLOY_BLOCK, abi_encode_string(PALADIN_URL_INITIAL)),
            (PALADIN_CHANGE_BLOCK, abi_encode_string(PALADIN_URL_UPDATED)),
        ],
    )
    state.nonces[PALADIN_OWNER.lower()] = 2
    state.balances[PALADIN_OWNER.lower()] = 74880000000000  # 0.00007488 ETH
    state.blocks[PALADIN_HEAD_BLOCK] = {
        "timestamp": TS_HEAD,
        "transactions": [],
    }
    state.blocks[PALADIN_DEPLOY_BLOCK] = {
        "timestamp": TS_DEPLOY,
        "transactions": [
            {
                "hash": PALADIN_DEPLOY_TX,
                "from": PALADIN_OWNER,
                "to": None,
                "input": "0x6080604052",
            }
        ],
    }
    state.receipts[PALADIN_DEPLOY_TX.lower()] = {
        "transactionHash": PALADIN_DEPLOY_TX,
        "contractAddress": PALADIN_CONTRACT,
    }
    state.blocks[PALADIN_CHANGE_BLOCK] = {
        "timestamp": TS_CHANGE,
        "transactions": [
            {
                "hash": "0x1111111111111111111111111111111111111111111111111111111111111111",
                "from": "0x000000000000000000000000000000000000dead",
                "to": "0x000000000000000000000000000000000000beef",
                "input": "0x12345678",
            },
            {
                "hash": PALADIN_CHANGE_TX,
                "from": PALADIN_OWNER,
                "to": PALADIN_CONTRACT,
                "input": "0x3011d25c" + ("00" * 64),
            },
        ],
    }
    return state


def run_cli(argv: List[str]) -> Tuple[int, str, str]:
    """Invoke eh_inspect.main(argv) capturing stdout and stderr."""
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = eh_inspect.main(argv)
    return code, out.getvalue(), err.getvalue()


class TestABIDecoding(unittest.TestCase):
    def test_decode_string_defanged_and_raw(self) -> None:
        encoded = abi_encode_string(PALADIN_URL_UPDATED)
        defanged = eh_inspect.decode_abi_return(encoded, selector="0xc5754813", raw=False)
        self.assertEqual(defanged["decoded_type"], "string")
        self.assertEqual(
            defanged["value"],
            "wxxs://192[.]162[.]199[.]220[.]sslip[.]io/ws/agent",
        )
        self.assertIsNone(defanged["warning"])

        raw_res = eh_inspect.decode_abi_return(encoded, selector="0xc5754813", raw=True)
        self.assertEqual(raw_res["decoded_type"], "string")
        self.assertEqual(raw_res["value"], PALADIN_URL_UPDATED)

    def test_decode_binary_bytes_payload(self) -> None:
        # Boatnet-like non-UTF-8 AES ciphertext blob.
        blob = bytes([0xDE, 0xAD, 0xFF, 0x00, 0x91, 0x82, 0x73, 0x64, 0xFE, 0x10])
        encoded = abi_encode_bytes(blob)
        res = eh_inspect.decode_abi_return(encoded, selector="0x6d4ce63c")
        self.assertEqual(res["decoded_type"], "bytes")
        self.assertEqual(res["value"], "0x" + blob.hex())

    def test_decode_address_and_uint256_and_bool(self) -> None:
        addr_res = eh_inspect.decode_abi_return(
            abi_encode_address(PALADIN_OWNER), selector="0x8da5cb5b"
        )
        self.assertEqual(addr_res["decoded_type"], "address")
        self.assertEqual(addr_res["value"], PALADIN_OWNER)

        uint_res = eh_inspect.decode_abi_return(abi_encode_uint256(42))
        self.assertEqual(uint_res["decoded_type"], "uint256")
        self.assertEqual(uint_res["value"], 42)

        bool_res = eh_inspect.decode_abi_return(
            abi_encode_uint256(1), selector="0x5c975abb"
        )
        self.assertEqual(bool_res["decoded_type"], "bool")
        self.assertIs(bool_res["value"], True)

    def test_decode_empty_and_malformed_and_truncated(self) -> None:
        empty_res = eh_inspect.decode_abi_return("0x")
        self.assertEqual(empty_res["decoded_type"], "empty")

        odd_res = eh_inspect.decode_abi_return("0xabc")
        self.assertEqual(odd_res["decoded_type"], "raw")
        self.assertIn("odd-length", odd_res["warning"])

        bad_hex = eh_inspect.decode_abi_return("0xzzzz")
        self.assertEqual(bad_hex["decoded_type"], "raw")
        self.assertIn("invalid hex", bad_hex["warning"])

        short_word = eh_inspect.decode_abi_return("0x11223344")
        self.assertEqual(short_word["decoded_type"], "raw")
        self.assertIn("truncated ABI return", short_word["warning"])

        # Dynamic header claiming 120 bytes with only 4 bytes present.
        trunc_dyn = (
            "0x"
            + (32).to_bytes(32, "big").hex()
            + (120).to_bytes(32, "big").hex()
            + "deadbeef"
        )
        trunc_res = eh_inspect.decode_abi_return(trunc_dyn)
        self.assertEqual(trunc_res["decoded_type"], "raw")
        self.assertIn("truncated dynamic ABI payload", trunc_res["warning"])


class TestOpcodeWalker(unittest.TestCase):
    def test_skips_push_immediates_and_cbor_metadata_and_reads_solc(self) -> None:
        bytecode = build_paladin_bytecode()
        selectors, solc_ver, code_end = eh_inspect.extract_selectors(bytecode)
        self.assertEqual(
            selectors,
            ["0x3011d25c", "0x8da5cb5b", "0xc5754813", "0xf2fde38b"],
        )
        self.assertEqual(solc_ver, "0.8.36")
        self.assertLess(code_end, len(bytecode))
        # Verify none of the embedded decoy PUSH4 values leaked through.
        for decoy in ("0xdeadbeef", "0xcafebabe", "0x11223344", "0xbaadf00d", "0x08c379a0", "0x4e487b71"):
            self.assertNotIn(decoy, selectors)

    def test_bytecode_without_cbor_metadata(self) -> None:
        raw_code = b"\x63\x6d\x4c\xe6\x3c\x14\x60\x10\x57\x00"
        selectors, solc_ver, code_end = eh_inspect.extract_selectors(raw_code)
        self.assertEqual(selectors, ["0x6d4ce63c"])
        self.assertIsNone(solc_ver)
        self.assertEqual(code_end, len(raw_code))


class TestSanitizationAndDefanging(unittest.TestCase):
    def test_defang_all_schemes_hosts_and_ips(self) -> None:
        cases = [
            ("http://198.51.100.7:8080/a", "hxxp://198[.]51[.]100[.]7:8080/a"),
            ("https://c2.example.org/stage", "hxxps://c2[.]example[.]org/stage"),
            ("ws://192.0.2.5/feed", "wx://192[.]0[.]2[.]5/feed"),
            (
                PALADIN_URL_INITIAL,
                "wxxs://paladin-panel[.]global[.]ssl[.]fastly[.]net/ws/agent",
            ),
            (
                PALADIN_URL_UPDATED,
                "wxxs://192[.]162[.]199[.]220[.]sslip[.]io/ws/agent",
            ),
            ("connect 203.0.113.9 and bad.domain.net", "connect 203[.]0[.]113[.]9 and bad[.]domain[.]net"),
        ]
        for raw_val, expected in cases:
            self.assertEqual(eh_inspect.defang_text(raw_val), expected)

    def test_strip_ansi_osc_control_and_bidi_chars(self) -> None:
        hostile = "\x1b[31m\x1b]0;forged-title\x07https://evil.example.com/\x07\r\n\u202eok\x1b[0m"
        clean_defanged = eh_inspect.format_chain_string(hostile, raw=False)
        self.assertEqual(clean_defanged, "hxxps://evil[.]example[.]com/ok")
        clean_raw = eh_inspect.format_chain_string(hostile, raw=True)
        self.assertEqual(clean_raw, "https://evil.example.com/ok")
        self.assertNotIn("\x1b", clean_raw)
        self.assertNotIn("\x07", clean_raw)
        self.assertNotIn("\u202e", clean_raw)


class TestSafetyControls(unittest.TestCase):
    def test_private_rpc_urls_refused_unless_allowed(self) -> None:
        private_urls = [
            "https://summer-bitter-slug.matic.quiknode.pro/a1b2c3d4e5f60718293a4b5c6d7e8f90/",
            "https://base-mainnet.g.alchemy.com/v2/AbCdEfGhIjKlMnOpQrStUvWxYz123456",
            "https://rpc.example.org/?apikey=mysecret",
            "https://rpc.example.org/?key=12345",
            "https://rpc.example.org/?token=abc",
            "https://user:pass@rpc.example.org/",
        ]
        for url in private_urls:
            with self.assertRaises(eh_inspect.UsageError):
                eh_inspect.check_rpc_url(url, allow_private=False)
            self.assertEqual(eh_inspect.check_rpc_url(url, allow_private=True), url)

        for public_url in (
            "https://mainnet.base.org",
            "https://arb1.arbitrum.io/rpc",
            "http://127.0.0.1:8545/",
        ):
            self.assertEqual(
                eh_inspect.check_rpc_url(public_url, allow_private=False), public_url
            )

        with self.assertRaises(eh_inspect.UsageError):
            eh_inspect.check_rpc_url("file:///etc/passwd", allow_private=True)

    def test_method_allowlist_rejection(self) -> None:
        state = make_paladin_state()
        with StubRPCServer(state) as srv:
            client = eh_inspect.RPCClient(srv.url, rate_limit=0, max_calls=10)
            for forbidden in (
                "eth_sendRawTransaction",
                "eth_sendTransaction",
                "personal_sign",
                "debug_traceTransaction",
            ):
                with self.assertRaises(eh_inspect.RPCMethodNotAllowedError):
                    client.call(forbidden, [])
            self.assertEqual(client.call_count, 0)
            self.assertEqual(state.recorded_requests, [])

    def test_http_429_exponential_backoff_recovers(self) -> None:
        state = make_paladin_state()
        state.fail_429_remaining = 2
        sleeps: List[float] = []
        with StubRPCServer(state) as srv:
            client = eh_inspect.RPCClient(
                srv.url,
                rate_limit=0,
                max_calls=10,
                sleep_fn=sleeps.append,
            )
            result = client.call("eth_chainId", [])
        self.assertEqual(result, hex(8453))
        self.assertEqual(sleeps, [0.5, 1.0])
        self.assertEqual(client.call_count, 3)

    def test_rpc_call_cap_enforced(self) -> None:
        state = make_paladin_state()
        with StubRPCServer(state) as srv:
            code, out, err = run_cli(
                [
                    "--rpc",
                    srv.url,
                    "--max-calls",
                    "3",
                    "--rate-limit",
                    "0",
                    PALADIN_CONTRACT,
                ]
            )
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("RPC call limit reached (3 calls)", err)


class TestEndToEndStubServer(unittest.TestCase):
    def test_paladin_full_history_json_and_text(self) -> None:
        state = make_paladin_state()
        expected_sha256 = hashlib.sha256(build_paladin_bytecode()).hexdigest()

        with StubRPCServer(state) as srv:
            code_json, out_json, err_json = run_cli(
                [
                    "--rpc",
                    srv.url,
                    "--history",
                    "--from-block",
                    "69000000",
                    "--rate-limit",
                    "0",
                    "--json",
                    PALADIN_CONTRACT,
                ]
            )
            code_txt, out_txt, err_txt = run_cli(
                [
                    "--rpc",
                    srv.url,
                    "--history",
                    "--from-block",
                    "69000000",
                    "--rate-limit",
                    "0",
                    PALADIN_CONTRACT,
                ]
            )

        self.assertEqual(code_json, 0, err_json)
        self.assertEqual(err_json, "")
        data = json.loads(out_json)

        self.assertEqual(data["schema_version"], "1.0")
        self.assertEqual(data["mode"], "inspect")
        self.assertTrue(data["defanged"])
        self.assertEqual(data["chain"]["chain_id"], 8453)
        self.assertEqual(data["chain"]["name"], "Base Mainnet")
        self.assertEqual(data["chain"]["head_block"], PALADIN_HEAD_BLOCK)

        contract = data["contract"]
        self.assertEqual(contract["bytecode_sha256"], expected_sha256)
        self.assertEqual(contract["solc_version"], "0.8.36")
        self.assertEqual(
            contract["selectors"],
            ["0x3011d25c", "0x8da5cb5b", "0xc5754813", "0xf2fde38b"],
        )

        # Owner wallet nonce and balance.
        owner = contract["owner"]
        self.assertEqual(owner["address"], PALADIN_OWNER)
        self.assertEqual(owner["nonce"], 2)
        self.assertEqual(owner["balance_eth"], "0.00007488")

        # Deployment and rotation history.
        history = contract["history"]
        self.assertTrue(history["available"])
        self.assertEqual(history["deployment"]["block"], PALADIN_DEPLOY_BLOCK)
        self.assertEqual(history["deployment"]["timestamp"], "2026-12-12T18:12:44Z")
        self.assertEqual(history["deployment"]["tx_hash"], PALADIN_DEPLOY_TX)
        self.assertEqual(history["deployment"]["deployer"], PALADIN_OWNER)

        panel_events = [
            ev for ev in history["events"] if ev["selector"] == "0xc5754813"
        ]
        self.assertEqual(len(panel_events), 2)
        self.assertEqual(panel_events[0]["kind"], "DEPLOY")
        self.assertEqual(panel_events[0]["block"], PALADIN_DEPLOY_BLOCK)
        self.assertEqual(
            panel_events[0]["value"],
            "wxxs://paladin-panel[.]global[.]ssl[.]fastly[.]net/ws/agent",
        )
        self.assertEqual(panel_events[1]["kind"], "UPDATE")
        self.assertEqual(panel_events[1]["block"], PALADIN_CHANGE_BLOCK)
        self.assertEqual(panel_events[1]["timestamp"], "2026-12-14T18:56:50Z")
        self.assertEqual(panel_events[1]["tx_hash"], PALADIN_CHANGE_TX)
        self.assertEqual(panel_events[1]["tx_from"], PALADIN_OWNER)
        self.assertEqual(panel_events[1]["tx_selector"], "0x3011d25c")
        self.assertEqual(
            panel_events[1]["value"],
            "wxxs://192[.]162[.]199[.]220[.]sslip[.]io/ws/agent",
        )

        # Verify every RPC call was in the allowlist.
        for req in state.recorded_requests:
            self.assertIn(req["method"], eh_inspect.RPC_METHOD_ALLOWLIST)

        # Verify plain-text report contents.
        self.assertEqual(code_txt, 0, err_txt)
        self.assertIn("Base Mainnet (chain_id=8453)", out_txt)
        self.assertIn("solc 0.8.36", out_txt)
        self.assertIn("69543943 (2026-12-12T18:12:44Z)", out_txt)
        self.assertIn("70421173", out_txt)
        self.assertIn("sel=0x3011d25c", out_txt)
        self.assertIn("0.00007488 ETH", out_txt)
        self.assertIn("wxxs://192[.]162[.]199[.]220[.]sslip[.]io/ws/agent", out_txt)

    def test_multiple_getter_rotations_in_order(self) -> None:
        state = make_paladin_state()
        second_change = 71000000
        state.set_call_timeline(
            PALADIN_CONTRACT,
            "0xc5754813",
            [
                (PALADIN_DEPLOY_BLOCK, abi_encode_string("https://v1.example.org/a")),
                (PALADIN_CHANGE_BLOCK, abi_encode_string("https://v2.example.org/b")),
                (second_change, abi_encode_string("https://v3.example.org/c")),
            ],
        )
        state.blocks[second_change] = {
            "timestamp": TS_CHANGE + 86400,
            "transactions": [
                {
                    "hash": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "from": PALADIN_OWNER,
                    "to": PALADIN_CONTRACT,
                    "input": "0x3011d25c1234",
                }
            ],
        }
        with StubRPCServer(state) as srv:
            code, out, err = run_cli(
                [
                    "--rpc",
                    srv.url,
                    "--history",
                    "--from-block",
                    "69000000",
                    "--rate-limit",
                    "0",
                    "--json",
                    PALADIN_CONTRACT,
                ]
            )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        panel_events = [
            ev
            for ev in data["contract"]["history"]["events"]
            if ev["selector"] == "0xc5754813"
        ]
        self.assertEqual(
            [(ev["block"], ev["value"]) for ev in panel_events],
            [
                (PALADIN_DEPLOY_BLOCK, "hxxps://v1[.]example[.]org/a"),
                (PALADIN_CHANGE_BLOCK, "hxxps://v2[.]example[.]org/b"),
                (second_change, "hxxps://v3[.]example[.]org/c"),
            ],
        )

    def test_non_archive_fallback_reports_message_and_continues(self) -> None:
        state = make_paladin_state()
        state.non_archive = True

        with StubRPCServer(state) as srv:
            code_txt, out_txt, err_txt = run_cli(
                [
                    "--rpc",
                    srv.url,
                    "--history",
                    "--from-block",
                    "69000000",
                    "--rate-limit",
                    "0",
                    PALADIN_CONTRACT,
                ]
            )
            code_json, out_json, err_json = run_cli(
                [
                    "--rpc",
                    srv.url,
                    "--history",
                    "--from-block",
                    "69000000",
                    "--rate-limit",
                    "0",
                    "--json",
                    PALADIN_CONTRACT,
                ]
            )

        self.assertEqual(code_txt, 0, err_txt)
        self.assertIn("history unavailable: RPC node is not archive", out_txt)
        self.assertIn("Owner wallet:", out_txt)
        self.assertIn("panelAddress()", out_txt)

        self.assertEqual(code_json, 0, err_json)
        data = json.loads(out_json)
        self.assertFalse(data["contract"]["history"]["available"])
        self.assertEqual(
            data["contract"]["history"]["unavailable_reason"],
            "history unavailable: RPC node is not archive",
        )
        self.assertEqual(data["contract"]["owner"]["address"], PALADIN_OWNER)

    def test_raw_mode_and_control_char_stripping_over_rpc(self) -> None:
        state = make_paladin_state()
        hostile_url = "\x1b[31m" + PALADIN_URL_UPDATED + "\x07\x1b[0m"
        state.set_call_timeline(
            PALADIN_CONTRACT,
            "0xc5754813",
            [(PALADIN_DEPLOY_BLOCK, abi_encode_string(hostile_url))],
        )
        with StubRPCServer(state) as srv:
            code, out, err = run_cli(
                ["--rpc", srv.url, "--raw", "--rate-limit", "0", "--json", PALADIN_CONTRACT]
            )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertFalse(data["defanged"])
        panel_probe = next(
            p for p in data["contract"]["probes"] if p["selector"] == "0xc5754813"
        )
        self.assertEqual(panel_probe["value"], PALADIN_URL_UPDATED)
        self.assertNotIn("\x1b", panel_probe["value"])

    def test_keyed_getter_with_key_and_key_hex(self) -> None:
        state = StubRPCState()
        cogni_addr = "0xb5a3db644aad5124b17BF96c3782D5d7623b89fD"
        cogni_code = b"\x63\x8e\xaa\x6a\xc0\x14\x60\x10\x57\x00" + build_solc_cbor_metadata((0, 8, 28))
        state.add_contract(cogni_addr, 1000, cogni_code)
        expected_arg = b"collector".ljust(32, b"\x00").hex()
        state.set_call_timeline(
            cogni_addr,
            "0x8eaa6ac0" + expected_arg,
            [(1000, abi_encode_string("https://collector.example.net/c2"))],
        )

        with StubRPCServer(state) as srv:
            code1, out1, err1 = run_cli(
                [
                    "--rpc",
                    srv.url,
                    "--selector",
                    "0x8eaa6ac0",
                    "--key",
                    "collector",
                    "--rate-limit",
                    "0",
                    "--json",
                    cogni_addr,
                ]
            )
            code2, out2, err2 = run_cli(
                [
                    "--rpc",
                    srv.url,
                    "--selector",
                    "0x8eaa6ac0",
                    "--key-hex",
                    "0x636f6c6c6563746f72",
                    "--rate-limit",
                    "0",
                    "--json",
                    cogni_addr,
                ]
            )

        self.assertEqual(code1, 0, err1)
        self.assertEqual(code2, 0, err2)
        d1 = json.loads(out1)
        d2 = json.loads(out2)
        self.assertEqual(d1["contract"]["probes"][0]["value"], "hxxps://collector[.]example[.]net/c2")
        self.assertEqual(d2["contract"]["probes"][0]["value"], "hxxps://collector[.]example[.]net/c2")
        self.assertEqual(d1["contract"]["probes"][0]["calldata"], "0x8eaa6ac0" + expected_arg)

    def test_compare_two_contracts(self) -> None:
        state = make_paladin_state()
        second_code = (
            b"\x80\x63\x8d\xa5\xcb\x5b\x14\x60\x20\x57"
            b"\x80\x63\x6d\x4c\xe6\x3c\x14\x60\x30\x57\x00"
            + build_solc_cbor_metadata((0, 8, 36))
        )
        state.add_contract(PALADIN_COMPARE, PALADIN_DEPLOY_BLOCK, second_code)
        state.set_call_timeline(
            PALADIN_COMPARE,
            "0x8da5cb5b",
            [(PALADIN_DEPLOY_BLOCK, abi_encode_address(PALADIN_OWNER))],
        )
        state.set_call_timeline(
            PALADIN_COMPARE,
            "0x6d4ce63c",
            [(PALADIN_DEPLOY_BLOCK, abi_encode_string("https://sibling.example.org/p"))],
        )

        with StubRPCServer(state) as srv:
            code, out, err = run_cli(
                [
                    "--rpc",
                    srv.url,
                    "--compare",
                    PALADIN_COMPARE,
                    "--rate-limit",
                    "0",
                    "--json",
                    PALADIN_CONTRACT,
                ]
            )
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["mode"], "compare")
        cmp_info = data["compare"]
        self.assertFalse(cmp_info["same_bytecode"])
        self.assertTrue(cmp_info["same_solc"])
        self.assertTrue(cmp_info["same_owner"])
        self.assertEqual(cmp_info["shared_selectors"], ["0x8da5cb5b"])
        self.assertEqual(
            cmp_info["only_primary_selectors"],
            ["0x3011d25c", "0xc5754813", "0xf2fde38b"],
        )
        self.assertEqual(cmp_info["only_compare_selectors"], ["0x6d4ce63c"])

    def test_cli_exit_codes_and_help_examples(self) -> None:
        code_help, out_help, _ = run_cli(["--help"])
        self.assertEqual(code_help, 0)
        self.assertIn("Examples:", out_help)
        self.assertIn("--history", out_help)
        self.assertIn("--compare", out_help)
        self.assertIn("--key", out_help)
        self.assertIn("--json", out_help)

        # Missing both --chain and --rpc -> exit 2.
        code_missing, _, err_missing = run_cli([PALADIN_CONTRACT])
        self.assertEqual(code_missing, 2)
        self.assertIn("--chain", err_missing)

        # Bad address -> exit 2.
        code_addr, _, err_addr = run_cli(["--chain", "base", "0xnotanaddress"])
        self.assertEqual(code_addr, 2)
        self.assertIn("Invalid contract address", err_addr)

        # Refused private RPC -> exit 2.
        code_priv, _, err_priv = run_cli(
            [
                "--rpc",
                "https://rpc.quiknode.pro/a1b2c3d4e5f60718293a4b5c6d7e8f90/",
                PALADIN_CONTRACT,
            ]
        )
        self.assertEqual(code_priv, 2)
        self.assertIn("--allow-private-rpc", err_priv)

        # EOA (empty bytecode) -> exit 1.
        state = StubRPCState()
        with StubRPCServer(state) as srv:
            code_eoa, _, err_eoa = run_cli(
                ["--rpc", srv.url, "--rate-limit", "0", PALADIN_OWNER]
            )
        self.assertEqual(code_eoa, 1)
        self.assertIn("No contract bytecode found", err_eoa)


if __name__ == "__main__":
    unittest.main()
