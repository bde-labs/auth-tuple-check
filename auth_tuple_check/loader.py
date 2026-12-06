import json
import re
from typing import Dict, List, Optional, Sequence

from .model import (LIMIT_INPUT, MAX_ACCOUNTS, MAX_CODE_TEXT, MAX_TEXT, MAX_TUPLES, Account, AuthTuple, Document, InputError, Tx)

TOP_KEYS = ("chain_id", "tx", "authorization_list", "accounts", "allowlist")
TUPLE_KEYS = ("chain_id", "address", "nonce", "y_parity", "r", "s", "authority", "signing_hash")
DECIMAL_RE = re.compile("[0-9]+")
HEX_RE = re.compile("0x[0-9a-fA-F]+")
HEX_BYTES_RE = re.compile("0x([0-9a-fA-F]{2})*")


def reject(name: str) -> None:
    raise ValueError("not allowed")


def parse_text(text: str) -> Dict[str, object]:
    try:
        data = json.loads(text, parse_float=reject, parse_constant=reject)
    except (ValueError, RecursionError):
        raise InputError("not valid JSON")
    if not isinstance(data, dict):
        raise InputError("the top level must be a JSON object")
    return data


def obj(value: object, where: str, allowed: Sequence[str], required: Sequence[str]) -> Dict[str, object]:
    if not isinstance(value, dict):
        raise InputError("%s must be an object" % where)
    for key in value:
        if key not in allowed:
            raise InputError("%s has an unknown field: %s" % (where, key[:40]))
    for key in required:
        if key not in value:
            raise InputError("%s is missing %s" % (where, key))
    return value


def integer(value: object, where: str) -> int:
    """A JSON integer, a decimal string or a 0x hex string; at most 2**512 so that bounds can be reported."""
    result: Optional[int] = None
    try:
        if isinstance(value, int) and not isinstance(value, bool):
            result = value
        elif isinstance(value, str) and len(value) <= MAX_TEXT:
            if DECIMAL_RE.fullmatch(value):
                result = int(value, 10)
            elif HEX_RE.fullmatch(value):
                result = int(value, 16)
    except ValueError:
        result = None
    if result is None or result < 0 or result >= LIMIT_INPUT:
        raise InputError("%s must be a non-negative integer (a number, a decimal string or a 0x hex string)" % where)
    return result


def hex_bytes(value: object, where: str, max_text: int = MAX_TEXT) -> bytes:
    if not isinstance(value, str) or len(value) > max_text or HEX_BYTES_RE.fullmatch(value) is None:
        raise InputError("%s must be 0x followed by whole bytes in hex" % where)
    return bytes.fromhex(value[2:])


def address20(value: object, where: str) -> bytes:
    data = hex_bytes(value, where)
    if len(data) != 20:
        raise InputError("%s must be a 20-byte address" % where)
    return data


def parse_tuple(value: object, index: int) -> AuthTuple:
    where = "authorization_list[%d]" % index
    data = obj(value, where, TUPLE_KEYS, TUPLE_KEYS[:7])
    signing_hash = hex_bytes(data["signing_hash"], where + ".signing_hash") if "signing_hash" in data else None
    return AuthTuple(
        integer(data["chain_id"], where + ".chain_id"),
        hex_bytes(data["address"], where + ".address"),
        integer(data["nonce"], where + ".nonce"),
        integer(data["y_parity"], where + ".y_parity"),
        integer(data["r"], where + ".r"),
        integer(data["s"], where + ".s"),
        address20(data["authority"], where + ".authority"),
        signing_hash,
    )


def parse_accounts(value: object) -> Dict[bytes, Account]:
    if not isinstance(value, dict) or len(value) > MAX_ACCOUNTS:
        raise InputError("accounts must be an object with at most %d entries" % MAX_ACCOUNTS)
    accounts: Dict[bytes, Account] = {}
    for key, item in value.items():
        where = "accounts.%s" % key[:44]
        data = obj(item, where, ("nonce", "code"), ())
        nonce = integer(data["nonce"], where + ".nonce") if "nonce" in data else 0
        code = hex_bytes(data["code"], where + ".code", max_text=MAX_CODE_TEXT) if "code" in data else b""
        accounts[address20(key, "accounts key " + key[:44])] = Account(nonce, code)
    return accounts


def parse_document(text: str) -> Document:
    data = parse_text(text)
    obj(data, "file", TOP_KEYS, ("chain_id", "authorization_list"))
    raw = data["authorization_list"]
    if not isinstance(raw, list) or len(raw) > MAX_TUPLES:
        raise InputError("authorization_list must be a list of at most %d items" % MAX_TUPLES)
    tx: Optional[Tx] = None
    if "tx" in data:
        tx_data = obj(data["tx"], "tx", ("sender", "nonce"), ("sender", "nonce"))
        tx = Tx(address20(tx_data["sender"], "tx.sender"), integer(tx_data["nonce"], "tx.nonce"))
    allowlist: Optional[List[bytes]] = None
    if "allowlist" in data:
        items = data["allowlist"]
        if not isinstance(items, list) or len(items) > MAX_ACCOUNTS:
            raise InputError("allowlist must be a list of at most %d addresses" % MAX_ACCOUNTS)
        allowlist = [address20(item, "allowlist[%d]" % i) for i, item in enumerate(items)]
    return Document(
        integer(data["chain_id"], "chain_id"),
        tx,
        [parse_tuple(item, i) for i, item in enumerate(raw)],
        parse_accounts(data["accounts"]) if "accounts" in data else {},
        allowlist,
    )
