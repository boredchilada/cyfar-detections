"""Offline unit tests for tools/eh-extract.py."""

from __future__ import annotations

import ast
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


def _load_eh_extract():
    script_path = Path(__file__).resolve().parents[2] / "tools" / "eh-extract.py"
    spec = importlib.util.spec_from_file_location("eh_extract", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load {script_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


EH = _load_eh_extract()
SCRIPT_PATH = Path(__file__).resolve().parents[2] / "tools" / "eh-extract.py"

COLLECTOR_BYTES32 = (
    "636f6c6c6563746f72"
    "0000000000000000000000000000000000000000000000"
)

PALADIN_FIXTURE = "\n".join(
    [
        "runtimesvc/internal/blockchain.FetchPanel",
        "SL_BLOCKCHAIN_RPC",
        "https://base-rpc.publicnode.com",
        "SL_BLOCKCHAIN_CONTRACT",
        "0x57a006595189f5444bAbEeda1E9BD91EA1A541C7",
        "jsonrpc",
        "eth_call",
        "panelAddress()",
        "contract returned empty address",
    ]
)

BOATNET_FIXTURE = "\n".join(
    [
        "boatnet-unit-v2",
        "0x5D5abC33a4e5C602a002815d93806b204324D1a1",
        "6d4ce63c",
        "polygon.drpc.org",
        "polygon-bor.publicnode.com",
        "polygon.gateway.tenderly.co",
    ]
)

FAKE_QUIKNODE_TOKEN = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4"

COGNI_FIXTURE = "\n".join(
    [
        "const rpcs = [",
        '  "https://polygon-bor.publicnode.com",',
        '  "https://polygon.drpc.org",',
        f'  "https://synthetic-slug.matic.quiknode.pro/{FAKE_QUIKNODE_TOKEN}/"',
        "];",
        (
            'const body = "{\\"jsonrpc\\":\\"2.0\\",\\"method\\":\\"eth_call\\",'
            '\\"params\\":[{\\"to\\":\\"0xb5a3db644aad1234567890abcdef1234567890ab\\",'
            f'\\"data\\":\\"0x8eaa6ac0{COLLECTOR_BYTES32}\\"}},\\"latest\\"],\\"id\\":1}}";'
        ),
    ]
)


class TestOfflineGuarantee(unittest.TestCase):
    def test_no_network_imports(self) -> None:
        banned = {
            "urllib",
            "http",
            "socket",
            "ssl",
            "ftplib",
            "smtplib",
            "poplib",
            "imaplib",
            "telnetlib",
            "xmlrpc",
            "asyncio",
            "requests",
            "httpx",
            "aiohttp",
        }
        tree = ast.parse(SCRIPT_PATH.read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & banned, set())


class TestKeccak256(unittest.TestCase):
    def test_known_hash_vectors(self) -> None:
        self.assertEqual(
            EH.keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )
        self.assertEqual(
            EH.keccak256(b"abc").hex(),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        )
        # Must use original Keccak padding (0x01), not NIST SHA3-256 (0x06).
        self.assertNotEqual(EH.keccak256(b""), hashlib.sha3_256(b"").digest())

    def test_selector_vectors(self) -> None:
        vectors = {
            "panelAddress()": "0xc5754813",
            "owner()": "0x8da5cb5b",
            "get()": "0x6d4ce63c",
            "getEndpoint(bytes32)": "0x27282415",
            "transferOwnership(address)": "0xf2fde38b",
        }
        for sig, expected in vectors.items():
            with self.subTest(signature=sig):
                self.assertEqual(EH.function_selector(sig), expected)

    def test_rate_boundary_and_multiblock(self) -> None:
        for size in (135, 136, 137, 300):
            digest = EH.keccak256(b"A" * size)
            self.assertEqual(len(digest), 32)
            self.assertEqual(digest, EH.keccak256(b"A" * size))


class TestPaladinFixture(unittest.TestCase):
    def test_paladin_extraction_and_text_output(self) -> None:
        res = EH.extract_text(PALADIN_FIXTURE, source="paladin-strings.txt")
        by_kind = {}
        for f in res.findings:
            by_kind.setdefault(f.kind, []).append(f)

        self.assertEqual(len(by_kind["evm_address"]), 1)
        addr = by_kind["evm_address"][0]
        self.assertEqual(addr.value, "0x57a006595189f5444bAbEeda1E9BD91EA1A541C7")
        self.assertEqual(addr.chain_hint, "base")
        self.assertIn("SL_BLOCKCHAIN_CONTRACT", addr.context)

        sigs = by_kind["function_signature"]
        self.assertEqual(len(sigs), 1)
        self.assertEqual(sigs[0].value, "panelAddress()")
        self.assertEqual(sigs[0].selector, "0xc5754813")

        eth_calls = by_kind["eth_call"]
        self.assertEqual(len(eth_calls), 1)
        self.assertEqual(eth_calls[0].value, "eth_call")

        rpcs = by_kind["rpc_endpoint"]
        self.assertEqual(len(rpcs), 1)
        self.assertEqual(rpcs[0].value, "https://base-rpc.publicnode.com")
        self.assertEqual(rpcs[0].chain_hint, "base")
        self.assertFalse(rpcs[0].private)

        # Default text output defangs URLs and prints suggested eh-inspect command.
        text_out = EH.format_text([res], raw=False, redact=True)
        self.assertIn("https://base-rpc[.]publicnode[.]com", text_out)
        self.assertNotIn("https://base-rpc.publicnode.com", text_out)
        self.assertIn(
            "python3 tools/eh-inspect.py --chain base --history "
            "0x57a006595189f5444bAbEeda1E9BD91EA1A541C7",
            text_out,
        )

        # --raw disables defanging in text output.
        raw_out = EH.format_text([res], raw=True, redact=True)
        self.assertIn("https://base-rpc.publicnode.com", raw_out)


class TestBoatnetFixture(unittest.TestCase):
    def test_boatnet_polygon_rpcs_and_selector(self) -> None:
        res = EH.extract_text(BOATNET_FIXTURE, source="boatnet-strings.txt")
        addrs = [f for f in res.findings if f.kind == "evm_address"]
        sels = [f for f in res.findings if f.kind == "selector"]
        rpcs = [f for f in res.findings if f.kind == "rpc_endpoint"]

        self.assertEqual(len(addrs), 1)
        self.assertEqual(addrs[0].value, "0x5D5abC33a4e5C602a002815d93806b204324D1a1")
        self.assertEqual(addrs[0].chain_hint, "polygon")

        self.assertEqual(len(sels), 1)
        self.assertEqual(sels[0].value, "0x6d4ce63c")
        self.assertEqual(sels[0].signature, "get()")

        rpc_values = {f.value for f in rpcs}
        self.assertEqual(
            rpc_values,
            {
                "polygon.drpc.org",
                "polygon-bor.publicnode.com",
                "polygon.gateway.tenderly.co",
            },
        )
        for rpc in rpcs:
            self.assertEqual(rpc.chain_hint, "polygon")
            self.assertFalse(rpc.private)

        cmds = EH.build_suggested_commands(res.findings)
        self.assertEqual(
            cmds,
            [
                "python3 tools/eh-inspect.py --chain polygon --history "
                "0x5D5abC33a4e5C602a002815d93806b204324D1a1"
            ],
        )


class TestCogniFixture(unittest.TestCase):
    def test_escaped_eth_call_bytes32_and_redaction_on(self) -> None:
        res = EH.extract_text(COGNI_FIXTURE, source="cogni.js", redact=True)
        eth_calls = [f for f in res.findings if f.kind == "eth_call"]
        self.assertEqual(len(eth_calls), 1)
        call = eth_calls[0]
        self.assertEqual(call.to, "0xb5a3db644aad1234567890abcdef1234567890ab")
        self.assertEqual(call.selector, "0x8eaa6ac0")
        self.assertIsNone(call.selector_name)
        self.assertEqual(call.arg_ascii, "collector")
        self.assertEqual(call.chain_hint, "polygon")

        priv_rpcs = [f for f in res.findings if f.kind == "rpc_endpoint" and f.private]
        self.assertEqual(len(priv_rpcs), 1)
        self.assertEqual(
            priv_rpcs[0].value,
            f"https://synthetic-slug.matic.quiknode.pro/{EH.REDACTED_TOKEN}/",
        )
        self.assertTrue(priv_rpcs[0].redacted)
        self.assertEqual(priv_rpcs[0].chain_hint, "polygon")

        # Raw private token must never leak into text, JSON, JSONL, or context.
        for rendered in (
            EH.format_text([res], raw=False, redact=True),
            EH.format_text([res], raw=True, redact=True),
            EH.format_json([res]),
            EH.format_jsonl([res]),
        ):
            self.assertNotIn(FAKE_QUIKNODE_TOKEN, rendered)
            self.assertIn(EH.REDACTED_TOKEN, rendered)

    def test_redaction_off(self) -> None:
        res = EH.extract_text(COGNI_FIXTURE, source="cogni.js", redact=False)
        priv_rpcs = [f for f in res.findings if f.kind == "rpc_endpoint" and f.private]
        self.assertEqual(len(priv_rpcs), 1)
        self.assertIn(FAKE_QUIKNODE_TOKEN, priv_rpcs[0].value)
        self.assertFalse(priv_rpcs[0].redacted)
        text_out = EH.format_text([res], raw=True, redact=False)
        self.assertIn(FAKE_QUIKNODE_TOKEN, text_out)
        self.assertIn("UNREDACTED", text_out)

    def test_batch_eth_call_does_not_bleed_across_objects(self) -> None:
        batch = (
            '[{"jsonrpc":"2.0","method":"eth_call","params":[{"to":'
            '"0x1111111111111111111111111111111111111111","data":"0xc5754813"}]},'
            '{"jsonrpc":"2.0","method":"eth_call","params":[{"to":'
            '"0x2222222222222222222222222222222222222222","data":"0x6d4ce63c"}]}]'
        )
        res = EH.extract_text(batch, source="batch.json")
        calls = [f for f in res.findings if f.kind == "eth_call"]
        self.assertEqual(len(calls), 2)
        pairs = {(c.to, c.selector) for c in calls}
        self.assertEqual(
            pairs,
            {
                ("0x1111111111111111111111111111111111111111", "0xc5754813"),
                ("0x2222222222222222222222222222222222222222", "0x6d4ce63c"),
            },
        )


class TestRpcClassificationAndRedaction(unittest.TestCase):
    def test_public_hosts_all_six_chains(self) -> None:
        cases = [
            ("https://mainnet.base.org", "base"),
            ("https://bsc-dataseed.binance.org", "bsc"),
            ("https://polygon-rpc.com", "polygon"),
            ("https://ethereum-rpc.publicnode.com", "eth"),
            ("https://arb1.arbitrum.io/rpc", "arb"),
            ("https://mainnet.optimism.io", "op"),
        ]
        for url, expected_chain in cases:
            with self.subTest(url=url):
                classified = EH.classify_and_redact_rpc(url, redact=True)
                self.assertIsNotNone(classified)
                display, chain, is_private, was_redacted = classified
                self.assertEqual(display, url)
                self.assertEqual(chain, expected_chain)
                self.assertFalse(is_private)
                self.assertFalse(was_redacted)

    def test_private_rpc_providers_and_tokens(self) -> None:
        cases = [
            (
                "https://cool-slug.matic.quiknode.pro/deadbeef1234567890abcdef1234567890abcdef/",
                f"https://cool-slug.matic.quiknode.pro/{EH.REDACTED_TOKEN}/",
                "polygon",
            ),
            (
                "https://eth-mainnet.g.alchemy.com/v2/AbCdEf_0123456789-AbCdEf012345",
                f"https://eth-mainnet.g.alchemy.com/v2/{EH.REDACTED_TOKEN}",
                "eth",
            ),
            (
                "https://arbitrum-mainnet.infura.io/v3/0123456789abcdef0123456789abcdef",
                f"https://arbitrum-mainnet.infura.io/v3/{EH.REDACTED_TOKEN}",
                "arb",
            ),
            (
                "https://lb.drpc.org/ogrpc?network=optimism&dkey=DrpcSecretKey1234567890",
                f"https://lb.drpc.org/ogrpc?network=optimism&dkey={EH.REDACTED_TOKEN}",
                "op",
            ),
            (
                "https://rpc.ankr.com/bsc/0123456789abcdef0123456789abcdef",
                f"https://rpc.ankr.com/bsc/{EH.REDACTED_TOKEN}",
                "bsc",
            ),
            (
                "https://polygon-rpc.com/?api_key=TopSecretKey999",
                f"https://polygon-rpc.com/?api_key={EH.REDACTED_TOKEN}",
                "polygon",
            ),
            (
                "https://custom-base-rpc.example.net/v1/AbCdEfGhIjKlMnOpQrSt1234",
                f"https://custom-base-rpc.example.net/v1/{EH.REDACTED_TOKEN}",
                "base",
            ),
        ]
        for raw_url, expected_redacted, expected_chain in cases:
            with self.subTest(url=raw_url):
                classified = EH.classify_and_redact_rpc(raw_url, redact=True)
                self.assertIsNotNone(classified)
                display, chain, is_private, was_redacted = classified
                self.assertEqual(display, expected_redacted)
                self.assertEqual(chain, expected_chain)
                self.assertTrue(is_private)
                self.assertTrue(was_redacted)

                unredacted = EH.classify_and_redact_rpc(raw_url, redact=False)
                self.assertIsNotNone(unredacted)
                self.assertEqual(unredacted[0], raw_url)
                self.assertTrue(unredacted[2])
                self.assertFalse(unredacted[3])


class TestBenignNoise(unittest.TestCase):
    def test_benign_noise_produces_zero_findings(self) -> None:
        noise_lines = [
            # Git SHA-1 commits (40 hex chars without 0x prefix)
            "commit a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",
            "tree 4f6ffbe25460dad92917e4fa61531772d17691c5",
            "parent 9c47bda7b9ad9aaff10af520fbd2a6a0daa35368",
            # CSS colors (including 8-hex RGBA matching a known selector value)
            ".btn { color: #fff; background: #1a2b3c; border-color: #6d4ce63c; }",
            # 0x memory offsets and short hex constants
            "mov rax, 0x00007ff8a1b2c3d4",
            "offset=0x1000 base=0x00401000 flag=0xdeadbeef zero=0x0",
            # Zero address and EVM precompiles 0x01..0x0a
            "0x0000000000000000000000000000000000000000",
            *[f"0x{i:040x}" for i in range(1, 11)],
            # 64-hex transaction hash (not a 40-hex address)
            "tx=0x4f6ffbe25460dad92917e4fa61531772d17691c5fd9b7ea7c0cc1a1475aef0f5",
            # Ordinary code calls and definitions
            "val = mapping.get()",
            "owner_name = ctx->owner()",
            "def owner():",
            "function get() { return 42; }",
            # Benign non-RPC URLs
            "https://docs.base.org/guides/introduction",
            "https://example.com/static/app.js",
        ]
        res = EH.extract_text("\n".join(noise_lines), source="benign.txt")
        self.assertEqual(res.findings, [])


class TestControlCharSanitization(unittest.TestCase):
    def test_control_chars_and_ansi_stripped_from_context(self) -> None:
        hostile = (
            "\x1b[31mFAKE_ALERT\x1b[0m\x00\x07\x9b2J "
            "0x57a006595189f5444bAbEeda1E9BD91EA1A541C7 "
            "\x1b]0;window-title\x07\r"
        )
        res = EH.extract_text(hostile, source="hostile.txt")
        self.assertEqual(len(res.findings), 1)
        ctx = res.findings[0].context
        self.assertNotIn("\x1b", ctx)
        self.assertNotIn("[31m", ctx)
        self.assertNotIn("window-title", ctx)
        for ch in ctx:
            code = ord(ch)
            self.assertFalse(code < 0x20 or (0x7F <= code <= 0x9F), f"control char U+{code:04X}")


class TestOutputFormatsAndInputs(unittest.TestCase):
    def test_jsonl_schema_and_json_output(self) -> None:
        res = EH.extract_text(COGNI_FIXTURE, source="cogni.js")

        jsonl_out = EH.format_jsonl([res])
        lines = [ln for ln in jsonl_out.splitlines() if ln.strip()]
        self.assertGreaterEqual(len(lines), 4)
        required_keys = {"kind", "value", "chain_hint", "line", "context"}
        for line in lines:
            obj = json.loads(line)
            self.assertTrue(required_keys.issubset(obj.keys()), f"missing keys in {obj}")
            self.assertIsInstance(obj["line"], int)
            self.assertIsInstance(obj["kind"], str)
            self.assertIsInstance(obj["value"], str)
            self.assertIsInstance(obj["context"], str)

        json_doc = json.loads(EH.format_json([res]))
        self.assertEqual(len(json_doc["findings"]), len(lines))
        self.assertEqual(json_doc["summary"]["rpc_endpoints_private"], 1)
        self.assertEqual(json_doc["summary"]["eth_calls"], 1)
        self.assertTrue(json_doc["suggested_commands"])

    def test_gzip_input_and_gzip_bomb_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            gz_path = Path(tmpdir) / "paladin.txt.gz"
            with gzip.open(gz_path, "wb") as fh:
                fh.write(PALADIN_FIXTURE.encode("utf-8"))

            stdout = io.StringIO()
            with mock.patch.object(sys, "stdout", stdout):
                rc = EH.main(["--json", str(gz_path)])
            self.assertEqual(rc, 0)
            doc = json.loads(stdout.getvalue())
            self.assertEqual(doc["summary"]["evm_addresses"], 1)
            self.assertEqual(doc["summary"]["function_signatures"], 1)

            # Gzip bomb: 18 MiB of zeros compresses to ~18 KiB and exceeds 16 MiB cap + ratio cap.
            bomb_path = Path(tmpdir) / "bomb.gz"
            with gzip.open(bomb_path, "wb", compresslevel=9) as fh:
                fh.write(b"\x00" * (18 * 1024 * 1024))

            with self.assertRaises(EH.GzipBombError):
                EH.read_source_text(str(bomb_path))

            stderr = io.StringIO()
            with mock.patch.object(sys, "stderr", stderr):
                rc = EH.main([str(bomb_path)])
            self.assertNotEqual(rc, 0)
            self.assertIn("gzip", stderr.getvalue().lower())

            # Tight custom max_gzip_bytes cap also refuses cleanly.
            with self.assertRaises(EH.GzipBombError):
                EH.read_source_text(str(gz_path), max_gzip_bytes=32)

    def test_file_size_cap_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            big_path = Path(tmpdir) / "big.txt"
            big_path.write_bytes(b"A" * 2048)

            with self.assertRaises(EH.InputLimitError):
                EH.read_source_text(str(big_path), max_bytes=1024)

            stderr = io.StringIO()
            with mock.patch.object(sys, "stderr", stderr):
                rc = EH.main(["--max-bytes", "1024", str(big_path)])
            self.assertNotEqual(rc, 0)
            self.assertIn("limit", stderr.getvalue().lower())

    def test_stdin_binary_and_text_streams(self) -> None:
        # Buffered binary stdin (normal pipe)
        bin_stdin = io.TextIOWrapper(io.BytesIO(PALADIN_FIXTURE.encode("utf-8")), encoding="utf-8")
        stdout = io.StringIO()
        with mock.patch.object(sys, "stdin", bin_stdin), mock.patch.object(sys, "stdout", stdout):
            rc = EH.main(["--jsonl", "-"])
        self.assertEqual(rc, 0)
        objs = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
        self.assertTrue(any(o["kind"] == "evm_address" for o in objs))

        # Text-only StringIO stdin (common in unit tests)
        text_stdin = io.StringIO(BOATNET_FIXTURE)
        stdout2 = io.StringIO()
        with mock.patch.object(sys, "stdin", text_stdin), mock.patch.object(sys, "stdout", stdout2):
            rc2 = EH.main(["-"])
        self.assertEqual(rc2, 0)
        self.assertIn("0x5D5abC33a4e5C602a002815d93806b204324D1a1", stdout2.getvalue())

    def test_cli_no_redact_and_raw_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sample = Path(tmpdir) / "cogni.js"
            sample.write_text(COGNI_FIXTURE, encoding="utf-8")

            stdout_default = io.StringIO()
            with mock.patch.object(sys, "stdout", stdout_default):
                rc = EH.main([str(sample)])
            self.assertEqual(rc, 0)
            out_default = stdout_default.getvalue()
            self.assertNotIn(FAKE_QUIKNODE_TOKEN, out_default)
            self.assertIn(EH.REDACTED_TOKEN, out_default)
            self.assertIn("[.]", out_default)

            stdout_raw = io.StringIO()
            with mock.patch.object(sys, "stdout", stdout_raw):
                rc2 = EH.main(["--raw", "--no-redact", str(sample)])
            self.assertEqual(rc2, 0)
            out_raw = stdout_raw.getvalue()
            self.assertIn(FAKE_QUIKNODE_TOKEN, out_raw)
            self.assertIn("https://polygon-bor.publicnode.com", out_raw)


if __name__ == "__main__":
    unittest.main()
