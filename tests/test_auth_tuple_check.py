import hashlib
import io
import json
import os
import unittest
from typing import Dict, List, Optional, Tuple, Union

from auth_tuple_check.cli import main
from auth_tuple_check.encoding import keccak256, rlp, signing_message, sponge
from auth_tuple_check.model import InputError

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, "samples")
SENDER = "0x" + "aa" * 20
AUTH = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
ADDR_A = "0x" + "11" * 20
ADDR_B = "0x" + "22" * 20
ADDR_C = "0x" + "33" * 20
ZERO = "0x" + "00" * 20
R_OK = "0x" + "11" * 32
S_OK = "0x" + "22" * 32
Row = Dict[str, object]
Source = Union[Dict[str, object], str]


def tup(**changes: object) -> Dict[str, object]:
    """One authorization tuple: chain 1, delegate 0x1111..., nonce 0, a low-s signature, authority 0x7E5F...Bdf."""
    item: Dict[str, object] = {"chain_id": 1, "address": ADDR_A, "nonce": 0, "y_parity": 0, "r": R_OK, "s": S_OK, "authority": AUTH}
    item.update(changes)
    return item


def doc(*tuples: Dict[str, object], **changes: object) -> Dict[str, object]:
    item: Dict[str, object] = {"chain_id": 1, "tx": {"sender": SENDER, "nonce": 0}, "authorization_list": list(tuples)}
    item.update(changes)
    return item


def run(sources: Dict[str, Source], extra: Optional[List[str]] = None) -> Tuple[int, List[Row], str]:
    """Run main on in-memory files with --json; returns the exit code, the rows and stderr."""
    out, err = io.StringIO(), io.StringIO()

    def reader(path: str) -> str:
        if path not in sources:
            raise InputError("cannot read the file")
        item = sources[path]
        return item if isinstance(item, str) else json.dumps(item)

    code = main(["--json"] + (extra or []) + list(sources), out, err, reader)
    rows: List[Row] = json.loads(out.getvalue()) if out.getvalue() else []
    return code, rows, err.getvalue()


def one(item: Dict[str, object], extra: Optional[List[str]] = None) -> Tuple[int, List[Row]]:
    code, rows, _ = run({"f.json": item}, extra)
    return code, rows


def has(rows: List[Row], check: str, severity: str, text: str, index: Optional[int] = None) -> bool:
    return any(r["check"] == check and r["severity"] == severity and text in str(r["message"]) and (index is None or r["tuple"] == index) for r in rows)


def count(rows: List[Row], severity: str) -> int:
    return sum(1 for r in rows if r["severity"] == severity)


class AuthTupleCheckTests(unittest.TestCase):
    def test_keccak_of_empty_input(self) -> None:
        self.assertEqual(keccak256(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")

    def test_permutation_matches_sha3_with_sha3_padding(self) -> None:
        for size in (0, 1, 55, 135, 136, 137, 271, 272, 273, 1000):
            data = bytes(i % 251 for i in range(size))
            self.assertEqual(sponge(data, 6), hashlib.sha3_256(data).digest(), size)
            self.assertNotEqual(sponge(data, 1), sponge(data, 6), size)

    def test_rlp_known_values(self) -> None:
        self.assertEqual(rlp(0).hex(), "80")
        self.assertEqual(rlp(1).hex(), "01")
        self.assertEqual(rlp(127).hex(), "7f")
        self.assertEqual(rlp(128).hex(), "8180")
        self.assertEqual(rlp(1024).hex(), "820400")
        self.assertEqual(rlp(b"").hex(), "80")
        self.assertEqual(rlp(b"dog").hex(), "83646f67")
        self.assertEqual(rlp([]).hex(), "c0")
        self.assertEqual(rlp([b"cat", b"dog"]).hex(), "c88363617483646f67")
        self.assertEqual(rlp(bytes(56)).hex(), "b838" + "00" * 56)
        self.assertEqual(rlp([bytes(30), bytes(30)]).hex(), "f83e" + ("9e" + "00" * 30) * 2)

    def test_chain_1_message_and_hash(self) -> None:
        self.assertEqual(rlp([1, bytes.fromhex("11" * 20), 0]).hex(), "d70194111111111111111111111111111111111111111180")
        self.assertEqual(keccak256(signing_message(1, bytes.fromhex("11" * 20), 0)).hex(), "d35655e0048045ff05a91979004fc1afa8325086bbab53c2498ecfcfe431d99f")
        code, rows = one(doc(tup(signing_hash="0xd35655e0048045ff05a91979004fc1afa8325086bbab53c2498ecfcfe431d99f")))
        self.assertEqual(code, 0)
        self.assertTrue(has(rows, "digest-and-code", "info", "= 0xd35655e0048045ff05a91979004fc1afa8325086bbab53c2498ecfcfe431d99f, rlp 0xd70194111111111111111111111111111111111111111180", 0))
        self.assertEqual(count(rows, "error"), 0)

    def test_universal_chain_id_is_an_error_unless_allowed(self) -> None:
        item = doc(tup(chain_id=0, signing_hash="0xbce043d2be6b6a6257ca659ae30d27657722aeedb466b2256c750e0de08654ba"))
        code, rows = one(item)
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "scope", "error", "chain_id 0 is universal", 0))
        self.assertTrue(has(rows, "digest-and-code", "info", "rlp 0xd78094111111111111111111111111111111111111111180", 0))
        code, rows = one(item, ["--allow-universal"])
        self.assertEqual(code, 0)
        self.assertTrue(has(rows, "scope", "warning", "chain_id 0 is universal", 0))

    def test_sepolia_message_and_hash(self) -> None:
        item = doc(tup(chain_id=11155111, nonce=7, signing_hash="0x97f1f576ef83e1ec3ebf083cd7427c34c2d710c13616d04de02b8008b6e0fe5b"), chain_id=11155111, accounts={AUTH: {"nonce": 7}})
        code, rows = one(item)
        self.assertEqual(code, 0)
        self.assertTrue(has(rows, "digest-and-code", "info", "rlp 0xda83aa36a794111111111111111111111111111111111111111107", 0))

    def test_revocation_is_a_note_and_clears_the_delegation(self) -> None:
        item = doc(tup(address=ZERO, nonce=1, signing_hash="0x397fc2d6f03e1be9ab7ff9b87528f3363ef0163fe3b36f42f5065980b6f357b3"), accounts={AUTH: {"nonce": 1, "code": "0xef0100" + "11" * 20}})
        code, rows = one(item)
        self.assertEqual(code, 0)
        self.assertTrue(has(rows, "scope", "info", "revocation", 0))
        self.assertTrue(has(rows, "nonce-order", "info", "delegation cleared"))
        self.assertTrue(has(rows, "digest-and-code", "info", "holds a delegation to 0x" + "11" * 20))
        self.assertEqual(count(rows, "error"), 0)

    def test_universal_revocation_is_always_an_error(self) -> None:
        code, rows = one(doc(tup(address=ZERO, chain_id=0)), ["--allow-universal"])
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "scope", "error", "a revocation with chain_id 0", 0))

    def test_wrong_signing_hash_exits_1(self) -> None:
        code, rows = one(doc(tup(signing_hash="0x" + "00" * 32)))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "digest-and-code", "error", "does not match the computed 0xd35655e0", 0))

    def test_nonce_2_to_the_64_is_transaction_invalid(self) -> None:
        code, rows = one(doc(tup(nonce="18446744073709551616")))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "bounds", "error", "transaction invalid: nonce is not below 2^64", 0))
        self.assertFalse(has(rows, "bounds", "error", "tuple skipped", 0))
        self.assertEqual([r for r in rows if r["check"] == "digest-and-code"], [])

    def test_nonce_2_to_the_64_minus_1_is_skipped(self) -> None:
        code, rows = one(doc(tup(nonce="18446744073709551615")))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "bounds", "error", "tuple skipped: nonce is 2^64-1", 0))
        self.assertFalse(has(rows, "bounds", "error", "transaction invalid", 0))

    def test_high_s_is_skipped(self) -> None:
        code, rows = one(doc(tup(s="0xf6849484abdab32077d4ea7cbf59af47bcb9ae32c96a8dec8bb6aa2eed7bfd23")))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "bounds", "error", "tuple skipped: s is above secp256k1n/2", 0))
        half = "0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0"
        self.assertEqual(one(doc(tup(s=half)))[0], 0)
        above = "0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1"
        self.assertEqual(one(doc(tup(s=above)))[0], 1)

    def test_y_parity_2_is_skipped(self) -> None:
        code, rows = one(doc(tup(y_parity=2)))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "bounds", "error", "tuple skipped: y_parity 2 is not 0 or 1", 0))
        self.assertEqual(one(doc(tup(y_parity=1)))[0], 0)

    def test_r_and_s_of_zero_or_at_least_n_are_skipped(self) -> None:
        n = "0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
        for field, value, text in (("r", "0", "r is 0"), ("s", "0", "s is 0"), ("r", n, "r is at least secp256k1n"), ("s", n, "s is at least secp256k1n")):
            code, rows = one(doc(tup(**{field: value})))
            self.assertEqual(code, 1, text)
            self.assertTrue(has(rows, "bounds", "error", "tuple skipped: " + text, 0), text)

    def test_values_outside_the_validity_bounds_make_the_transaction_invalid(self) -> None:
        cases = {
            "chain_id is not below 2^256": tup(chain_id=2 ** 256),
            "address is 19 bytes, not 20": tup(address="0x" + "11" * 19),
            "y_parity is not below 2^8": tup(y_parity=256),
            "r is not below 2^256": tup(r=2 ** 256),
            "s is not below 2^256": tup(s=2 ** 256),
        }
        for text, item in cases.items():
            code, rows = one(doc(item))
            self.assertEqual(code, 1, text)
            self.assertTrue(has(rows, "bounds", "error", "transaction invalid: " + text, 0), text)

    def test_empty_authorization_list_is_an_error(self) -> None:
        code, rows = one(doc())
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "bounds", "error", "authorization_list is empty"))
        self.assertIsNone(rows[0]["tuple"])

    def test_self_sponsored_tuple_needs_tx_nonce_plus_one(self) -> None:
        sender = {"sender": AUTH, "nonce": 5}
        accounts = {AUTH: {"nonce": 5}}
        code, rows = one(doc(tup(nonce=5), tx=sender, accounts=accounts))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "nonce-order", "error", "carries tx.nonce 5, but the sender's nonce is incremented first, so it must carry 6", 0))
        code, rows = one(doc(tup(nonce=6), tx=sender, accounts=accounts))
        self.assertEqual(code, 0)
        self.assertTrue(has(rows, "nonce-order", "info", "delegate 0x" + "11" * 20))

    def test_two_tuples_with_nonces_0_and_1_keep_the_last_delegate(self) -> None:
        code, rows = one(doc(tup(nonce=0, address=ADDR_A), tup(nonce=1, address=ADDR_B)))
        self.assertEqual(code, 0)
        self.assertEqual(count(rows, "warning"), 0)
        self.assertTrue(has(rows, "nonce-order", "info", "delegate 0x" + "22" * 20 + " (last valid occurrence)"))

    def test_a_repeated_nonce_skips_the_second_tuple(self) -> None:
        code, rows = one(doc(tup(nonce=0, address=ADDR_A), tup(nonce=0, address=ADDR_B)))
        self.assertEqual(code, 0)
        self.assertTrue(has(rows, "nonce-order", "warning", "tuple skipped: nonce 0 does not match the authority's nonce 1", 1))
        self.assertTrue(has(rows, "nonce-order", "info", "delegate 0x" + "11" * 20 + " (last valid occurrence)"))

    def test_account_nonce_and_unknown_accounts(self) -> None:
        code, rows = one(doc(tup(nonce=3), accounts={AUTH: {"nonce": 4}}))
        self.assertEqual(code, 0)
        self.assertTrue(has(rows, "nonce-order", "warning", "does not match the authority's nonce 4", 0))
        code, rows = one(doc(tup(nonce=0)))
        self.assertEqual(count(rows, "warning"), 0)

    def test_delegation_code_is_decoded_and_malformed_code_is_an_error(self) -> None:
        good = "0xef0100" + "11" * 20
        code, rows = one(doc(tup(), accounts={AUTH: {"nonce": 0, "code": good}}))
        self.assertEqual(code, 0)
        self.assertTrue(has(rows, "digest-and-code", "info", "holds a delegation to 0x" + "11" * 20))
        code, rows = one(doc(tup(), accounts={AUTH: {"nonce": 0, "code": "0xef0100" + "11" * 19}}))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "digest-and-code", "error", "malformed delegation indicator"))
        code, rows = one(doc(tup(), accounts={AUTH: {"nonce": 0, "code": "0xef0101" + "11" * 20}}))
        self.assertEqual(code, 1)

    def test_authority_with_contract_code_is_skipped_with_a_warning(self) -> None:
        code, rows = one(doc(tup(), accounts={AUTH: {"nonce": 0, "code": "0x6080604052"}}))
        self.assertEqual(code, 0)
        self.assertTrue(has(rows, "nonce-order", "warning", "holds code that is neither empty nor a delegation", 0))

    def test_long_account_bytecode_is_checked(self) -> None:
        code, rows = one(doc(tup(), accounts={AUTH: {"nonce": 0, "code": "0x" + "60" * 70}}))
        self.assertEqual(code, 0)
        self.assertTrue(has(rows, "nonce-order", "warning", "holds code that is neither empty nor a delegation", 0))
        code, rows, err = run({"f.json": doc(tup(), accounts={AUTH: {"nonce": 0, "code": "0x" + "60" * 32768}})})
        self.assertEqual((code, rows), (2, []))
        self.assertTrue(err.startswith("error: f.json: "))

    def test_invalid_transaction_suppresses_final_state_simulation(self) -> None:
        code, rows = one(doc(tup(nonce=0, address=ADDR_A), tup(nonce="18446744073709551616")))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "bounds", "error", "transaction invalid: nonce is not below 2^64", 1))
        self.assertEqual([r for r in rows if r["check"] == "nonce-order"], [])

    def test_delegate_not_on_the_allowlist_is_an_error(self) -> None:
        code, rows = one(doc(tup(), allowlist=[ADDR_C]))
        self.assertEqual(code, 1)
        self.assertTrue(has(rows, "scope", "error", "is not on the allowlist", 0))
        self.assertEqual(one(doc(tup(), allowlist=[ADDR_A]))[0], 0)
        self.assertEqual(one(doc(tup(address=ZERO, nonce=0), allowlist=[ADDR_C]))[0], 0)

    def test_a_tuple_for_another_chain_is_a_warning_and_is_not_simulated(self) -> None:
        code, rows = one(doc(tup(chain_id=5, nonce=0), tup(nonce=0)))
        self.assertEqual(code, 0)
        self.assertTrue(has(rows, "scope", "warning", "chain_id 5 is not this file's chain_id 1", 0))
        self.assertEqual(count(rows, "warning"), 1)

    def test_integers_may_be_numbers_decimal_strings_or_hex_strings(self) -> None:
        for value in (7, "7", "0x7", "0x07"):
            code, rows = one(doc(tup(nonce=value), accounts={AUTH: {"nonce": 7}}))
            self.assertEqual(code, 0, value)
            self.assertTrue(has(rows, "digest-and-code", "info", "rlp 0xd70194111111111111111111111111111111111111111107", 0), value)

    def test_invalid_input_exits_2(self) -> None:
        bad: Dict[str, Source] = {
            "unknown top-level field": doc(tup(), extra=1),
            "unknown tuple field": doc(tup(extra=1)),
            "missing authority": doc({k: v for k, v in tup().items() if k != "authority"}),
            "boolean nonce": doc(tup(nonce=True)),
            "negative nonce": doc(tup(nonce=-1)),
            "decimal point": doc(tup(nonce="1.5")),
            "float nonce": json.dumps(doc(tup())).replace('"nonce": 0', '"nonce": 0.5'),
            "too many characters": doc(tup(nonce="9" * 141)),
            "2 to the 512": doc(tup(nonce="0x1" + "0" * 128)),
            "bad hex": doc(tup(address="0xzz")),
            "odd hex": doc(tup(address="0x123")),
            "authority of 19 bytes": doc(tup(authority="0x" + "11" * 19)),
            "list not a list": doc(authorization_list={}),
            "tx without nonce": doc(tup(), tx={"sender": SENDER}),
            "allowlist entry too short": doc(tup(), allowlist=["0x11"]),
            "account key too short": doc(tup(), accounts={"0x11": {}}),
            "account unknown field": doc(tup(), accounts={AUTH: {"balance": 1}}),
            "nan": json.dumps(doc(tup())).replace('"nonce": 0', '"nonce": NaN'),
            "not an object": "[1]",
        }
        for label, source in bad.items():
            code, rows, err = run({"f.json": source})
            self.assertEqual((code, rows), (2, []), label)
            self.assertTrue(err.startswith("error: f.json: "), label)

    def test_malformed_json_exits_2(self) -> None:
        code, rows, err = run({"bad.json": "{"})
        self.assertEqual((code, rows, err), (2, [], "error: bad.json: not valid JSON" + chr(10)))
        out, err_io = io.StringIO(), io.StringIO()
        self.assertEqual(main([os.path.join(SAMPLES, "malformed.json")], out, err_io), 2)
        self.assertEqual(out.getvalue(), "")

    def test_usage_errors_exit_2(self) -> None:
        usage = "error: expected [--json] [--allow-universal] FILE.json..." + chr(10)
        for argv in ([], ["--json"], ["--bogus", "a.json"], ["--json", "--json", "a.json"], ["--allow-universal", "--allow-universal", "a.json"]):
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(main(argv, out, err, lambda path: ""), 2, argv)
            self.assertEqual((out.getvalue(), err.getvalue()), ("", usage), argv)

    def test_text_output_line_shape(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        code = main(["a.json"], out, err, lambda path: json.dumps(doc(tup(chain_id=0))))
        self.assertEqual(code, 1)
        lines = out.getvalue().split(chr(10))
        self.assertEqual(lines[-1], "")
        self.assertIn("a.json 0 scope error: chain_id 0 is universal: the signature is replayable on every chain where the nonce matches [EIP-7702 step 1, arXiv 2512.12174]", lines)
        self.assertTrue(any(line.startswith("a.json 0 digest-and-code info: message to sign is keccak256(0x05 || rlp) = 0x") for line in lines))

    def test_json_output_keys_and_file_level_rows(self) -> None:
        _, rows = one(doc(tup(), tup(nonce=1)))
        self.assertEqual(sorted(rows[0]), ["check", "file", "message", "rule", "severity", "tuple"])
        self.assertEqual([r["tuple"] for r in rows], [0, 1, None])
        self.assertEqual(rows[0]["file"], "f.json")

    def test_files_are_reported_in_argument_order_and_a_bad_file_stops_output(self) -> None:
        code, rows, _ = run({"b.json": doc(tup()), "a.json": doc(tup(chain_id=0))})
        self.assertEqual(code, 1)
        self.assertEqual([r["file"] for r in rows if r["check"] == "digest-and-code" and r["tuple"] == 0], ["b.json", "a.json"])
        code, rows, err = run({"ok.json": doc(tup()), "bad.json": "{"})
        self.assertEqual((code, rows, err), (2, [], "error: bad.json: not valid JSON" + chr(10)))

    def test_unreadable_file_exits_2(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        self.assertEqual(main([os.path.join(SAMPLES, "missing.json")], out, err), 2)
        self.assertTrue(err.getvalue().endswith(": cannot read the file" + chr(10)))

    def test_committed_samples_have_the_expected_exit_codes(self) -> None:
        expected = {
            "base": 0, "sepolia": 0, "revocation": 0, "self-sponsor-ok": 0, "two-tuples": 0,
            "universal": 1, "bad-hash": 1, "nonce-skipped": 1, "high-s": 1, "self-sponsor-bad": 1, "bad-delegation-code": 1, "not-allowlisted": 1, "empty-list": 1,
            "malformed": 2,
        }
        self.assertEqual(sorted(os.listdir(SAMPLES)), sorted(name + ".json" for name in expected))
        for name, code in expected.items():
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(main([os.path.join(SAMPLES, name + ".json")], out, err), code, name)


if __name__ == "__main__":
    unittest.main()
