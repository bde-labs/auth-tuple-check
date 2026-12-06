from typing import Dict, List, Optional, Set

from .encoding import keccak256, rlp, signing_message
from .model import (DELEGATION_PREFIX, HALF_N, LIMIT_8, LIMIT_64, LIMIT_256, SECP256K1_N, ZERO_ADDRESS, AuthTuple, Document, Finding)

R_VALID = "EIP-7702 validity"
R_STEP1 = "EIP-7702 step 1"
R_STEP2 = "EIP-7702 step 2"
R_STEP3 = "EIP-7702 step 3"
R_STEP5 = "EIP-7702 step 5"
R_STEP6 = "EIP-7702 step 6"
R_STEP9 = "EIP-7702 step 9"
R_EIP2 = "EIP-2"
R_REPLAY = "EIP-7702 step 1, arXiv 2512.12174"
R_ALLOW = "Trail of Bits 2026-11-06"
R_DIGEST = "EIP-7702 authority signature"
R_CODE = "EIP-7702 delegation indicator"


def hx(data: bytes) -> str:
    return "0x" + data.hex()


def bounds_findings(doc: Document) -> List[Finding]:
    out: List[Finding] = []
    if not doc.tuples:
        out.append(Finding(None, "bounds", "error", "transaction invalid: authorization_list is empty", R_VALID))
    for i, t in enumerate(doc.tuples):
        limits = (("chain_id", t.chain_id, LIMIT_256, "2^256"), ("nonce", t.nonce, LIMIT_64, "2^64"), ("y_parity", t.y_parity, LIMIT_8, "2^8"), ("r", t.r, LIMIT_256, "2^256"), ("s", t.s, LIMIT_256, "2^256"))
        if len(t.address) != 20:
            out.append(Finding(i, "bounds", "error", "transaction invalid: address is %d bytes, not 20" % len(t.address), R_VALID))
        for name, value, limit, text in limits:
            if value >= limit:
                out.append(Finding(i, "bounds", "error", "transaction invalid: %s is not below %s" % (name, text), R_VALID))
        if t.nonce == LIMIT_64 - 1:
            out.append(Finding(i, "bounds", "error", "tuple skipped: nonce is 2^64-1, which is never accepted", R_STEP2))
        if 2 <= t.y_parity < LIMIT_8:
            out.append(Finding(i, "bounds", "error", "tuple skipped: y_parity %d is not 0 or 1" % t.y_parity, R_STEP3))
        for name, value in (("r", t.r), ("s", t.s)):
            if value == 0:
                out.append(Finding(i, "bounds", "error", "tuple skipped: %s is 0" % name, R_STEP3))
            elif SECP256K1_N <= value < LIMIT_256:
                out.append(Finding(i, "bounds", "error", "tuple skipped: %s is at least secp256k1n" % name, R_STEP3))
        if HALF_N < t.s < SECP256K1_N:
            out.append(Finding(i, "bounds", "error", "tuple skipped: s is above secp256k1n/2", R_EIP2))
    return out


def scope_findings(doc: Document, allow_universal: bool) -> List[Finding]:
    out: List[Finding] = []
    for i, t in enumerate(doc.tuples):
        revocation = t.address == ZERO_ADDRESS
        if revocation:
            out.append(Finding(i, "scope", "info", "revocation: the zero address clears the authority's delegation", R_STEP9))
        if t.chain_id == 0:
            if revocation:
                out.append(Finding(i, "scope", "error", "a revocation with chain_id 0 clears the delegation on every chain where the nonce matches", R_REPLAY))
            else:
                severity = "warning" if allow_universal else "error"
                out.append(Finding(i, "scope", severity, "chain_id 0 is universal: the signature is replayable on every chain where the nonce matches", R_REPLAY))
        elif t.chain_id != doc.chain_id and t.chain_id < LIMIT_256:
            out.append(Finding(i, "scope", "warning", "chain_id %d is not this file's chain_id %d: the tuple is skipped here" % (t.chain_id, doc.chain_id), R_STEP1))
        if doc.allowlist is not None and len(t.address) == 20 and not revocation and t.address not in doc.allowlist:
            out.append(Finding(i, "scope", "error", "delegate %s is not on the allowlist" % hx(t.address), R_ALLOW))
    return out


def is_delegation(code: bytes) -> bool:
    return len(code) == 23 and code.startswith(DELEGATION_PREFIX)


def dead_tuples(doc: Document) -> Set[int]:
    """Tuples that never reach the state steps: a bounds problem, or a chain id that is neither 0 nor the file's."""
    dead: Set[int] = set()
    for i, t in enumerate(doc.tuples):
        bad = len(t.address) != 20 or t.chain_id >= LIMIT_256 or t.nonce >= LIMIT_64 - 1 or t.y_parity > 1
        bad = bad or not (0 < t.r < SECP256K1_N) or not (0 < t.s <= HALF_N)
        if bad or (t.chain_id != 0 and t.chain_id != doc.chain_id):
            dead.add(i)
    return dead


def transaction_invalid(doc: Document) -> bool:
    """True when the transaction itself fails EIP-7702 validity and cannot change state."""
    if not doc.tuples:
        return True
    for t in doc.tuples:
        if len(t.address) != 20 or t.chain_id >= LIMIT_256 or t.nonce >= LIMIT_64 or t.y_parity >= LIMIT_8 or t.r >= LIMIT_256 or t.s >= LIMIT_256:
            return True
    return False


def nonce_findings(doc: Document) -> List[Finding]:
    if transaction_invalid(doc):
        return []
    out: List[Finding] = []
    nonces: Dict[bytes, int] = {a: acct.nonce for a, acct in doc.accounts.items()}
    codes: Dict[bytes, bytes] = {a: acct.code for a, acct in doc.accounts.items()}
    if doc.tx is not None:
        nonces[doc.tx.sender] = doc.tx.nonce + 1
    delegates: Dict[bytes, Optional[bytes]] = {}
    dead = dead_tuples(doc)
    for i, t in enumerate(doc.tuples):
        if i in dead:
            continue
        code = codes.get(t.authority, b"")
        if code != b"" and not is_delegation(code):
            out.append(Finding(i, "nonce-order", "warning", "tuple skipped: authority %s holds code that is neither empty nor a delegation" % hx(t.authority), R_STEP5))
            continue
        expected = nonces.get(t.authority, 0)
        if t.nonce != expected:
            if doc.tx is not None and t.authority == doc.tx.sender and t.nonce == doc.tx.nonce and expected == doc.tx.nonce + 1:
                out.append(Finding(i, "nonce-order", "error", "self-sponsored tuple carries tx.nonce %d, but the sender's nonce is incremented first, so it must carry %d; as written the tuple is skipped" % (t.nonce, expected), R_STEP6))
            else:
                out.append(Finding(i, "nonce-order", "warning", "tuple skipped: nonce %d does not match the authority's nonce %d" % (t.nonce, expected), R_STEP6))
            continue
        nonces[t.authority] = expected + 1
        if t.address == ZERO_ADDRESS:
            codes[t.authority] = b""
            delegates[t.authority] = None
        else:
            codes[t.authority] = DELEGATION_PREFIX + t.address
            delegates[t.authority] = t.address
    for authority, delegate in delegates.items():
        text = "delegation cleared" if delegate is None else "delegate %s" % hx(delegate)
        out.append(Finding(None, "nonce-order", "info", "final state for %s: %s (last valid occurrence)" % (hx(authority), text), R_STEP9))
    return out


def digest_findings(doc: Document) -> List[Finding]:
    out: List[Finding] = []
    for i, t in enumerate(doc.tuples):
        if len(t.address) != 20 or t.chain_id >= LIMIT_256 or t.nonce >= LIMIT_64:
            continue
        encoded = rlp([t.chain_id, t.address, t.nonce])
        digest = keccak256(signing_message(t.chain_id, t.address, t.nonce))
        out.append(Finding(i, "digest-and-code", "info", "message to sign is keccak256(0x05 || rlp) = %s, rlp %s" % (hx(digest), hx(encoded)), R_DIGEST))
        if t.signing_hash is not None and t.signing_hash != digest:
            out.append(Finding(i, "digest-and-code", "error", "signing_hash %s does not match the computed %s" % (hx(t.signing_hash)[:70], hx(digest)), R_DIGEST))
    for address, account in doc.accounts.items():
        if is_delegation(account.code):
            out.append(Finding(None, "digest-and-code", "info", "account %s holds a delegation to %s" % (hx(address), hx(account.code[3:])), R_CODE))
        elif account.code[:2] == bytes([0xEF, 0x01]):
            out.append(Finding(None, "digest-and-code", "error", "malformed delegation indicator in account %s: code %s" % (hx(address), hx(account.code)[:70]), R_CODE))
    return out


def check_document(doc: Document, allow_universal: bool) -> List[Finding]:
    groups = [bounds_findings(doc), scope_findings(doc, allow_universal), nonce_findings(doc), digest_findings(doc)]
    order = {"bounds": 0, "scope": 1, "nonce-order": 2, "digest-and-code": 3}
    flat = [f for group in groups for f in group]
    return sorted(flat, key=lambda f: (len(doc.tuples) if f.index is None else f.index, order[f.check]))
