# Investigation tools

These are standalone Python scripts for investigating artifacts from Cyfar engagement reports. They need Python 3.9 or newer and no other packages, and they run on Linux, macOS and Windows.

The first two help with EtherHiding, where malware reads its command-and-control (C2) address from a smart contract on a public blockchain. Start with `eh-extract` to find the contract in a sample or log, then read the contract with `eh-inspect`.

## `eh-extract` (`tools/eh-extract.py`)

`eh-extract.py` pulls EtherHiding indicators out of `strings` dumps, scripts, web logs and PCAP text exports. It finds EVM contract addresses, `eth_call` JSON-RPC requests (including JSON-escaped ones and printable `bytes32` arguments), RPC endpoints with a chain hint, and function signatures such as `panelAddress()`, which it hashes to their 4-byte selectors.

### Safety

- Read-only and strictly offline. The script has no network imports.
- Caps input size at 64 MiB per file and 16 MiB decompressed for `.gz` files, and refuses gzip bombs.
- Redacts private RPC key tokens (QuikNode, Alchemy, Infura, dRPC keys, 20+ character path tokens, and API key query parameters) to `<REDACTED_RPC_TOKEN>` by default (`--no-redact` disables redaction).
- Defangs URLs in text output by default (`--raw` disables defanging).
- Strips ANSI escapes and control characters from context snippets.

### Usage

```sh
python3 tools/eh-extract.py sample-strings.txt
python3 tools/eh-extract.py access.log.1.gz
strings sample.bin | python3 tools/eh-extract.py -
python3 tools/eh-extract.py --jsonl sample-strings.txt
python3 tools/eh-extract.py --json sample-strings.txt
```

## `eh-inspect` (`tools/eh-inspect.py`)

`eh-inspect.py` reads an EtherHiding contract on Base, BNB Chain, Polygon, Ethereum, Arbitrum or Optimism through public JSON-RPC endpoints, with no explorer API key. It lists the contract's real 4-byte selectors from its bytecode, calls each one read-only, and decodes the answers. It also reads the owner wallet and searches the chain's archive for the block where the contract was deployed and every block where a stored value changed. That change history shows when the operator moved the C2.

### Safety

- Read-only. Restricts JSON-RPC calls to an allowlist of read-only methods and never signs or sends transactions.
- Uses public RPC endpoints by default and refuses `--rpc` URLs with obvious private key tokens unless `--allow-private-rpc` is passed.
- Never contacts extracted C2 URLs, domains, or IP addresses.
- Defangs returned URLs, domains, and IP addresses by default (`--raw` disables defanging).
- Strips terminal control characters from on-chain strings and applies rate and request-count limits.

### Usage

```sh
python3 tools/eh-inspect.py --chain base 0x57a006595189f5444bAbEeda1E9BD91EA1A541C7
python3 tools/eh-inspect.py --chain base --history 0x57a006595189f5444bAbEeda1E9BD91EA1A541C7
python3 tools/eh-inspect.py --chain polygon --selector 0x8eaa6ac0 --key collector 0x<contract>
python3 tools/eh-inspect.py --chain base --json 0x57a006595189f5444bAbEeda1E9BD91EA1A541C7
```

The `--selector 0x8eaa6ac0 --key collector` example probes a keyed getter whose function name is unknown.

## Worked example

Step 1: save the following lines to `sample-strings.txt`, then extract contract addresses, selectors, and RPC endpoints offline.

```text
SL_BLOCKCHAIN_CONTRACT=0x57a006595189f5444bAbEeda1E9BD91EA1A541C7
https://base-rpc.publicnode.com
panelAddress()
```

```sh
python3 tools/eh-extract.py sample-strings.txt
```

Output:

```text
Source: sample-strings.txt (113 bytes scanned, offline)

EVM addresses (1):
  0x57a006595189f5444bAbEeda1E9BD91EA1A541C7  (line 1, chain hint: base, near "SL_BLOCKCHAIN_CONTRACT=0x57a006595189f5444bAbEeda1E9BD91EA1A541C7")

JSON-RPC / selector hints (1):
  signature="panelAddress()" -> 0xc5754813  (line 3, built-in keccak256)

RPC endpoints (1 public, 0 private):
  [PUBLIC]  https://base-rpc[.]publicnode[.]com  (chain hint: base)

Next step (read-only):
  python3 tools/eh-inspect.py --chain base --history 0x57a006595189f5444bAbEeda1E9BD91EA1A541C7
```

To run the same extraction on a binary, pipe `strings` output into stdin with `strings sample.bin | python3 tools/eh-extract.py -`.

Step 2: run the suggested read-only `eh-inspect` command against the public Base RPC.

```sh
python3 tools/eh-inspect.py --chain base --history 0x57a006595189f5444bAbEeda1E9BD91EA1A541C7
```

Output on December 20th, 2026 (head block and timing will differ):

```text
Chain:        Base Mainnet (chain_id=8453)
RPC:          https://mainnet.base.org
Head block:   73060109 (2026-12-20T21:33:17Z)
Contract:     0x57a006595189f5444bAbEeda1E9BD91EA1A541C7
Bytecode:     3014 bytes | sha256=6378027adf15a4efddf9c6c5bf0abc581f32867f585d0f461a788c2b3c4e7323
Compiler:     solc 0.8.36

Function selectors (opcode walk, eth_call probes):
  0x3011d25c  unknown                       reverted (execution reverted)
  0x8da5cb5b  owner()                       (address) 0x66c2a7f91bc02b9db68a3288c4839ce26a8c5c18
  0xc5754813  panelAddress()                (string) wxxs://192[.]162[.]199[.]220[.]sslip[.]io/ws/agent
  0xf2fde38b  transferOwnership(address)    reverted (execution reverted)

Deployment (archive RPC binary search, no explorer key):
  block:      69543943 (2026-12-12T18:12:44Z)
  tx:         0x4f6ffbe25460dad92917e4fa61531772d17691c5fd9b7ea7c0cc1a1475aef0f5
  deployer:   0x66c2a7f91bc02b9db68a3288c4839ce26a8c5c18

Owner wallet: 0x66c2a7f91bc02b9db68a3288c4839ce26a8c5c18
  nonce:      2 outbound tx(s)
  balance:    0.00007488 ETH

On-chain value history (archive RPC binary search):
  [2026-12-12T18:12:44Z] block 69543943  DEPLOY  0x8da5cb5b (owner()) = 0x66c2a7f91bc02b9db68a3288c4839ce26a8c5c18
  [2026-12-12T18:12:44Z] block 69543943  DEPLOY  0xc5754813 (panelAddress()) = wxxs://paladin-panel[.]global[.]ssl[.]fastly[.]net/ws/agent
  [2026-12-14T18:56:50Z] block 70421173  UPDATE  tx=0x39af150529c93f79caf1f85ed21bdf599aa78cc1a850f737a24e211885ae3b4c from=0x66c2a7f91bc02b9db68a3288c4839ce26a8c5c18 sel=0x3011d25c
      0xc5754813 (panelAddress()) = wxxs://192[.]162[.]199[.]220[.]sslip[.]io/ws/agent

Completed in 15.77s (62 read-only RPC calls, 0 explorer API calls, 0 attacker contacts).
```

The contract was deployed on December 12th holding a Fastly hostname, and one transaction from the owner wallet on December 14th switched `panelAddress()` to the `sslip.io` address so running implants moved to a new C2. Full case context is in the [Paladin Loader engagement report](https://cyfar.ca/engagements/nemesiis-part-1-of-4-paladin-loader-an-etherhiding-go-rat).

## Running the tests

From the repository root:

```sh
python3 -m unittest discover -s tests/tools
```

The tests run offline and never contact a public RPC node.

## Limits

- `eh-inspect` only knows the history an archive JSON-RPC node can give it. A pruned node cannot answer for old blocks, and the tool then reports the history as unavailable.
- The default RPC call cap (200) can stop history lookups early on long-lived contracts. Raise it with `--max-calls` when needed.
- Selector names are guesses from a small built-in table of common Solidity signatures. Two different signatures can collide on a 4-byte selector, and unlisted selectors display as `unknown`.
- `eh-extract` reads static text and does not execute or deobfuscate scripts. Addresses, selectors, or RPC URLs built at runtime from split strings or encoded blobs will not appear in its output.
