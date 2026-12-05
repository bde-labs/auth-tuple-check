from typing import List, Sequence, Union

MASK = (1 << 64) - 1
RATE = 136
ROTATIONS = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
Item = Union[bytes, int, Sequence["Item"]]


def rol(value: int, shift: int) -> int:
    shift %= 64
    return ((value << shift) | (value >> (64 - shift))) & MASK


def round_constants() -> List[int]:
    """The 24 round constants of Keccak-f[1600], from the linear feedback shift register in the Keccak reference."""
    state, out = 1, []
    for _ in range(24):
        constant = 0
        for j in range(7):
            bit = state & 1
            state = ((state << 1) ^ 0x71) & 0xFF if state & 0x80 else state << 1
            if bit:
                constant |= 1 << ((1 << j) - 1)
        out.append(constant)
    return out


ROUND_CONSTANTS = round_constants()


def permute(lanes: List[int]) -> List[int]:
    a = list(lanes)
    for constant in ROUND_CONSTANTS:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rol(a[x + 5 * y], ROTATIONS[x][y])
        a = [b[i] ^ (~b[(i % 5 + 1) % 5 + 5 * (i // 5)] & b[(i % 5 + 2) % 5 + 5 * (i // 5)]) for i in range(25)]
        a[0] ^= constant
    return a


def sponge(data: bytes, pad: int) -> bytes:
    """A 256-bit sponge with rate 136. pad 1 is Keccak-256 (Ethereum); pad 6 is SHA3-256."""
    padded = bytearray(data)
    padded.append(pad)
    while len(padded) % RATE != 0:
        padded.append(0)
    padded[-1] |= 0x80
    lanes = [0] * 25
    for start in range(0, len(padded), RATE):
        for i in range(RATE // 8):
            lanes[i] ^= int.from_bytes(padded[start + 8 * i:start + 8 * i + 8], "little")
        lanes = permute(lanes)
    return b"".join(lanes[i].to_bytes(8, "little") for i in range(4))


def keccak256(data: bytes) -> bytes:
    return sponge(data, 1)


def rlp_length(length: int, offset: int) -> bytes:
    if length < 56:
        return bytes([offset + length])
    size = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(size)]) + size


def rlp(item: Item) -> bytes:
    """RLP for byte strings, non-negative integers (big-endian, no leading zeros, zero is 0x80) and lists."""
    if isinstance(item, int):
        return rlp(item.to_bytes((item.bit_length() + 7) // 8, "big"))
    if isinstance(item, bytes):
        if len(item) == 1 and item[0] < 0x80:
            return item
        return rlp_length(len(item), 0x80) + item
    body = b"".join(rlp(part) for part in item)
    return rlp_length(len(body), 0xC0) + body


def signing_message(chain_id: int, address: bytes, nonce: int) -> bytes:
    return bytes([5]) + rlp([chain_id, address, nonce])
