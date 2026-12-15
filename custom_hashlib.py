import struct

# *Constants

SIGMA = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    (14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
    (11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
    (7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
    (9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
    (2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
    (12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
    (13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
    (6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
    (10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0),
)

G_STEPS = (
    (0, 4, 8, 12, 0, 1), (1, 5, 9, 13, 2, 3), (2, 6, 10, 14, 4, 5), (3, 7, 11, 15, 6, 7),
    (0, 5, 10, 15, 8, 9), (1, 6, 11, 12, 10, 11), (2, 7, 8, 13, 12, 13), (3, 4, 9, 14, 14, 15),
)

IV_B = (
    0x6A09E667F3BCC908, 0xBB67AE8584CAA73B, 0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
    0x510E527FADE682D1, 0x9B05688C2B3E6C1F, 0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179,
)

IV_S = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)


# *Core Functions

def _core_blake2(data: bytes, key: bytes, digest_size: int, is_2b: bool) -> str:
    if is_2b:
        word_sz, block_sz, max_sz, rounds, rots, iv, fmt = (
            64, 128, 64, 12, (32, 24, 16, 63), IV_B, "Q"
        )
    else:
        word_sz, block_sz, max_sz, rounds, rots, iv, fmt = (
            32, 64, 32, 10, (16, 12, 8, 7), IV_S, "I"
        )

    if not (1 <= digest_size <= max_sz) or len(key) > max_sz:
        raise ValueError(f"Invalid digest_size or key length (> {max_sz} bytes)")

    mask = (1 << word_sz) - 1
    rotr = lambda x, n: ((x >> n) | (x << (word_sz - n))) & mask

    h = list(iv)
    h[0] ^= 0x01010000 ^ (len(key) << 8) ^ digest_size

    if key:
        data = key.ljust(block_sz, b"\x00") + data

    blocks = [data[i : i + block_sz] for i in range(0, max(1, len(data)), block_sz)]
    processed_bytes = 0

    for idx, block in enumerate(blocks):
        processed_bytes += len(block)
        m = struct.unpack(f"<16{fmt}", block.ljust(block_sz, b"\x00"))
        v = h + list(iv)
        v[12] ^= processed_bytes & mask
        v[13] ^= (processed_bytes >> word_sz) & mask
        if idx == len(blocks) - 1:
            v[14] ^= mask

        for r in range(rounds):
            s = SIGMA[r % 10]
            for a, b, c, d, i1, i2 in G_STEPS:
                v[a] = (v[a] + v[b] + m[s[i1]]) & mask
                v[d] = rotr(v[d] ^ v[a], rots[0])
                v[c] = (v[c] + v[d]) & mask
                v[b] = rotr(v[b] ^ v[c], rots[1])
                v[a] = (v[a] + v[b] + m[s[i2]]) & mask
                v[d] = rotr(v[d] ^ v[a], rots[2])
                v[c] = (v[c] + v[d]) & mask
                v[b] = rotr(v[b] ^ v[c], rots[3])

        h = [h[i] ^ v[i] ^ v[i + 8] for i in range(8)]

    return struct.pack(f"<8{fmt}", *h)[:digest_size].hex()


def blake2b(data: bytes, key: bytes = b"", digest_size: int = 64) -> str:
    return _core_blake2(data, key, digest_size, is_2b=True)


def blake2s(data: bytes, key: bytes = b"", digest_size: int = 32) -> str:
    return _core_blake2(data, key, digest_size, is_2b=False)


def is_equal(a: str, b: str) -> bool:
    return len(a) == len(b) and sum(ord(x) ^ ord(y) for x, y in zip(a, b)) == 0