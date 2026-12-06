# auth-tuple-check

Offline check of synthetic EIP-7702 authorization tuples before they are signed.

[![Checks](https://github.com/bde-labs/auth-tuple-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/auth-tuple-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing on your own file
uvx --from git+https://github.com/bde-labs/auth-tuple-check auth-tuple-check path/to/tuples.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/auth-tuple-check
auth-tuple-check path/to/tuples.json

# Or clone the repository and run on a bundled sample
git clone https://github.com/bde-labs/auth-tuple-check.git && cd auth-tuple-check
python3 -B -m auth_tuple_check samples/base.json
```

The bundled sample exits 0:

```
samples/base.json 0 digest-and-code info: message to sign is keccak256(0x05 || rlp) = 0xd35655e0048045ff05a91979004fc1afa8325086bbab53c2498ecfcfe431d99f, rlp 0xd70194111111111111111111111111111111111111111180 [EIP-7702 authority signature]
samples/base.json - nonce-order info: final state for 0x7e5f4552091a69125d5dfcb7b8c2659029395bdf: delegate 0x1111111111111111111111111111111111111111 (last valid occurrence) [EIP-7702 step 9]
```

The command is `python3 -B -m auth_tuple_check [--json] [--allow-universal] FILE.json...`. `--bogus`, a missing path, or no file exits 2. Exit 1 when any finding is an error. Exit 0 when no finding is an error.

An offline checker for made-up EIP-7702 authorization lists (the signed tuples that let an Ethereum account delegate to a contract's code). It reads a JSON file and tells you, before anything is signed or sent, whether each tuple is well formed, would make the transaction invalid, would be silently skipped, or is dangerous (valid on every chain, pointing at a contract that is not on your approved list, or a revocation). It also prints the exact 32-byte message the authority should sign. It only reads the files you name: no network, no key, no signing.

**This is an engineering demo with synthetic data. It is not security, legal or investment advice, and it promotes no project or token. It does not verify signatures:** each tuple carries a claimed `authority` address instead, because the tool never recovers a signer.

## Run

```
python3 -B -m auth_tuple_check [--json] [--allow-universal] FILE.json...
bash check
```

Output: one line per finding, `<file> <tuple-index> <check-id> <severity>: <message> [rule]`; `-` stands for a finding about the whole file or an account. `[rule]` names the EIP-7702 behaviour step (or EIP-2, or a source tag). Exit 1 if any finding is an `error`, 0 otherwise, 2 (nothing on stdout, one `error:` line on stderr) for an unreadable or invalid file. `--json` prints the findings as a list of objects with the keys `file`, `tuple`, `check`, `severity`, `message`, `rule`. `--allow-universal` downgrades a `chain_id` 0 tuple from `error` to `warning`, except for a revocation, which stays an `error`.

## File

Required: `chain_id` and `authorization_list` (a list of objects with `chain_id`, `address`, `nonce`, `y_parity`, `r`, `s`, the claimed `authority`, and an optional `signing_hash`). Optional: `tx` (`sender` and `nonce` of the transaction), `accounts` (a map of address to `nonce` and `code`) and `allowlist` (approved delegate addresses). Integers are JSON integers, decimal strings or `0x` hex strings; addresses and hashes are `0x` hex. Any other field is an error (exit 2).

## What it does

- Keccak-256 (not SHA3-256: the padding differs) and a small RLP encoder are written in this project with the standard library only. The message to sign is `keccak256(0x05 || rlp([chain_id, address, nonce]))`.
- The sender's nonce is incremented before the list is processed, so a tuple whose authority is the sender must carry `tx.nonce + 1`.
- A tuple is skipped, but the transaction still lands, when its chain id is neither 0 nor the transaction's, its nonce is 2^64-1, `y_parity` is not 0 or 1, `r` or `s` is 0 or at least secp256k1n, `s` is above secp256k1n/2, the authority holds code that is not a delegation, or the nonce does not match. A value outside the validity bounds makes the whole transaction invalid.
- The last valid tuple for an authority decides its final delegate.

## Not covered

Signature recovery, raw type-0x04 transaction decoding, gas and refund accounting, delegate-contract code review and any live chain lookup.

## Contributing

Bug reports and sanitized fixtures are welcome. Open an [issue](https://github.com/bde-labs/auth-tuple-check/issues) or start a [discussion](https://github.com/bde-labs/auth-tuple-check/discussions). Run `bash check` from the repository root to verify all tests offline.
