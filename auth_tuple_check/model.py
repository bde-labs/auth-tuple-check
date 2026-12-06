from typing import Dict, List, NamedTuple, Optional

MAX_FILE_BYTES = 65536
MAX_TUPLES = 200
MAX_ACCOUNTS = 200
MAX_TEXT = 140
MAX_CODE_TEXT = MAX_FILE_BYTES
LIMIT_256 = 1 << 256
LIMIT_64 = 1 << 64
LIMIT_8 = 1 << 8
LIMIT_INPUT = 1 << 512
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
HALF_N = SECP256K1_N // 2
ZERO_ADDRESS = bytes(20)
DELEGATION_PREFIX = bytes([0xEF, 0x01, 0x00])


class InputError(Exception):
    """A file that cannot be checked: the CLI prints it and exits 2."""


class AuthTuple(NamedTuple):
    chain_id: int
    address: bytes
    nonce: int
    y_parity: int
    r: int
    s: int
    authority: bytes
    signing_hash: Optional[bytes]


class Account(NamedTuple):
    nonce: int
    code: bytes


class Tx(NamedTuple):
    sender: bytes
    nonce: int


class Document(NamedTuple):
    chain_id: int
    tx: Optional[Tx]
    tuples: List[AuthTuple]
    accounts: Dict[bytes, Account]
    allowlist: Optional[List[bytes]]


class Finding(NamedTuple):
    index: Optional[int]
    check: str
    severity: str
    message: str
    rule: str
