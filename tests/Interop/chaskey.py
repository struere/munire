"""Independent Chaskey-8 and Chaskey-12 implementation from Mouha et al. (SAC 2014).

First checks the implementation against:
- Official 8-round Chaskey 16-byte vectors from Mouha's 2014 reference code, mirrored at:
  https://raw.githubusercontent.com/rurban/smhasher/master/chaskey.c
  SHA-256: d86429b65130724dadf13a7424fb905fc6c7c60c388690ea111507ac030b8daf
- Official 12-round Chaskey-12 8-byte vectors from Nicky Mouha's reference code:
  https://mouha.be/wp-content/uploads/chaskey12.c
  SHA-256: a5833a78d08b4c035e4c567a2e8124b8585df7508df893b4ec02c935d8e25f00

Then cross-checks Munire's Luau output on 1,200 random keys and message lengths 0..300.
"""
from pathlib import Path
import subprocess
import sys

MASK = 0xFFFFFFFF


def rotl(x: int, b: int) -> int:
    return ((x << b) | (x >> (32 - b))) & MASK


def timestwo(words: list[int]) -> list[int]:
    c = 0x87 if (words[3] >> 31) else 0
    return [
        ((words[0] << 1) ^ c) & MASK,
        ((words[1] << 1) | (words[0] >> 31)) & MASK,
        ((words[2] << 1) | (words[1] >> 31)) & MASK,
        ((words[3] << 1) | (words[2] >> 31)) & MASK,
    ]


def permute(v: list[int], rounds: int) -> list[int]:
    v0, v1, v2, v3 = v
    for _ in range(rounds):
        v0 = (v0 + v1) & MASK
        v1 = rotl(v1, 5) ^ v0
        v0 = rotl(v0, 16)
        v2 = (v2 + v3) & MASK
        v3 = rotl(v3, 8) ^ v2
        v0 = (v0 + v3) & MASK
        v3 = rotl(v3, 13) ^ v0
        v2 = (v2 + v1) & MASK
        v1 = rotl(v1, 7) ^ v2
        v2 = rotl(v2, 16)
    return [v0, v1, v2, v3]


def chaskey(key: bytes, message: bytes, rounds: int) -> bytes:
    assert len(key) == 16
    k = [int.from_bytes(key[i : i + 4], "little") for i in range(0, 16, 4)]
    k1 = timestwo(k)
    k2 = timestwo(k1)
    v = k[:]
    n = len(message)
    if n > 0 and n % 16 == 0:
        for i in range(0, n - 16, 16):
            for j in range(4):
                v[j] ^= int.from_bytes(message[i + 4 * j : i + 4 * j + 4], "little")
            v = permute(v, rounds)
        last = message[n - 16 : n]
        subkey = k1
    else:
        full = (n // 16) * 16
        for i in range(0, full, 16):
            for j in range(4):
                v[j] ^= int.from_bytes(message[i + 4 * j : i + 4 * j + 4], "little")
            v = permute(v, rounds)
        last = message[full:] + b"\x01" + b"\x00" * (15 - (n - full))
        subkey = k2
    for j in range(4):
        v[j] ^= int.from_bytes(last[4 * j : 4 * j + 4], "little") ^ subkey[j]
    v = permute(v, rounds)
    for j in range(4):
        v[j] ^= subkey[j]
    return b"".join(w.to_bytes(4, "little") for w in v)


# Official 8-round Chaskey 16-byte vectors (key = { 0x833D3433, 0x009F389F, 0x2398E64F, 0x417ACF39 } LE).
KEY_8 = b"".join(w.to_bytes(4, "little") for w in (0x833D3433, 0x009F389F, 0x2398E64F, 0x417ACF39))
VECTORS_8 = [
    "e58f2e79aa87ce75b550142d0b979111", "7b30a913892ce65088bd774518dcbbc0",
    "2289df5577f57f2cf49e8073c084504e", "64b2db1bd88076a0b82a5b8e13046620",
    "71d1b230fb3285e3167c7016f045ed73", "0c3d98bc6440b131a2d74c23f9bb920c",
    "8a68d00d6c7531e1dee6c59431219484", "5404677fe0035bf26283d619d8244d9f",
    "690f3309e0dcb56262a4fba4123c0df2", "beb1b3899273b995bf4a44f8fead5d75",
    "ae9d5bacacc0f86c45b9e756f0f8ecd7", "ecdbb0d5302569c18a363bd1596aaec0",
    "91332cfcd58c5c28ee08654506e289c7", "336f492958d562ac05d6bae0c638a5c5",
    "978466bfa1175227d47ac140c077d82e", "a44db951e84dccefea122419dd70c1bb",
    "a91c2779711c6ad64e47ca81ad1c8349", "68a98d0496d0254e97f86c2dca5939bc",
    "80d3450c9699d02f3b2ff431bfd07f8f", "723415d81e7bc3101dd6bdeeeeb13d7e",
    "43a54cfa1ed7750dcce061af450c650d", "ca1b8b80e04d037e7f598b6c25a7ac3f",
    "41a4afc7edefa4954e66a9c9319430a2", "410620364a1f8c2fdea5f627f9299d46",
    "351eba37621a4543915586e6ee78af19", "97f6b4864ff6a49386d0cbcb28bb76b4",
    "fa2a7dbee73d51ac379359fc3a3ea05e", "547f6dc5586a283e225a677999759c09",
    "ed080f3dde3f2ef38c1a8abbc4fea3c3", "f871c12e0983693372d1ef788cb964d7",
    "aceeec5c4c0874a100a4c39520e2be98", "2d0cddbbd9fcb6fa0e08ccdc1fb4049f",
    "aff7b360c8e7ee3798fd6c8360a02c78", "33ea44df98c3b2b06fce83053e826d84",
    "7511e3c74de3b46da10cd6da60ba5ae9", "3869dce0e3a7a084b595f6b70b016ab4",
    "666ceb1c74f2353527bc9d839c59b480", "f406a1bb7c699bd4d9b554b48be5692b",
    "398ad55a4428d5df66339734dc7d468f", "1f7ba667b3ec75359db1711c2bc985a8",
    "27ccabd5f5ef14910e3494a04b3757a4", "49df59b5cfb2c9de2bfe970fd754a05f",
    "2972ca2a771bff99e0666d158654a5f7", "fd965956ef8c988fe22cdc2786e18a2f",
    "473747be7b829025992385dc1965e42d", "7dab60f8888cf40033bbbf0a3818ea91",
    "e1c715def8ef901d2901c7abb4f0b2d9", "c3a2f0b3a7395577c13baa6c7efca6d5",
    "216e7c1259a4076c881385ad5bbfe822", "32f1f308e387b55705d57a08270c07fa",
    "24e826a86a1e853f76221f9d37ad6279", "3aa1a614fd62994678b24d91c28e9e3a",
    "f7dd20fe2952500694f3c9f98da96143", "3ca3e71d961cf837be67b9d9faa40fc0",
    "9a1ed05f6d482e9f09542093c27c4d81", "a55c7fe1d0bdd4373583401f03b6b643",
    "aeee7c81c09e6c79d7deb31b3b26c7ba", "637e82b7a0fe880991bd0038006b87cf",
    "4b8d24f0c8bda7acf3309e73c269c4e0", "b63e366747e0e8fae5c8c1f047cd8c82",
    "151dbd3d7b2d0905e3c66f21fb606844", "0291f3eb08174c8f362f9d5137547cc6",
    "54d4a08982a20192501e1beadcbe7117", "d7fa47908c6d13886b2888a42c35e97f",
]

# Official 12-round Chaskey-12 8-byte vectors (key = 00 11 22 ... ff).
KEY_12 = bytes(range(0, 0x100, 0x11))
VECTORS_12 = [
    "dd3e1849d6824555", "ed1da89ec93179ca", "98fe20a343cd666f", "f6f418acdd7d9fa1",
    "4cf04960099949f3", "75c83252653d3b57", "964b0461fbe92273", "141fa08bbf399636",
    "412d98ed936d4ab2", "fb0d98bc70e305f9", "36f88e1fda86c8ab", "4d1a1815868a5aa8",
    "7a7912c1999eae81", "9ca11137b4a34601", "7905142f3be77e67", "6a3ee3d35c043397",
    "d13970d7be9b2350", "32acd914bfda3bc8", "8a58d816cb7a1483", "03f4d66638efad8d",
    "f9932237ff05e831", "f5fedb134862b471", "8bb55486f38d57ea", "8a3acb94b5ad591c",
    "7ce3708723f7495f", "f42f3d2f405710c2", "b3933a167e5636ac", "899a7945423a5e1b",
    "65e12df5a695fac8", "b82449d8c8a06ae9", "a850dfbadefa4229", "fd42c39d08ab71a0",
    "b465c2412610bf84", "89c4a9ddb53e6991", "5a9af91eb095d331", "8e54914c151e46b0",
    "fab8ab0b5beaaec6", "60ad906acd06c823", "6b1e6bc2426dad17", "90328fd259889a8f",
    "f0f7815ee6f3d516", "97e7e2cebea826b8", "b0fa1845f72a76d6", "a468bdfcdf0aa9c7",
    "da84e11338387da7", "b30d5ead8e39f2bc", "178a43d2a008503e", "6dfaa705a8a06c70",
    "aa047f07c5ae8db4", "305bbb420c5d5ecc", "0832803159750f49", "9080254fb79bab1a",
    "61c285ca245774a4", "2aae035cfb61f97a", "f5289075c9ab39e5", "e65c423732dae795",
    "4b22cf0d9da8de3d", "2626ea2fa1f9abcf", "d1e17e6ec4a88da6", "1657442827ff640a",
    "fd155a40df15f630", "ffeb596f299f58b2", "be4ee4ed3975df87", "fc7f9df7991b87bc",
]


def main() -> None:
    for i, expected in enumerate(VECTORS_8):
        got = chaskey(KEY_8, bytes(range(i)), 8).hex()
        if got != expected:
            raise AssertionError(f"Chaskey-8 mismatch at length {i}: {got} != {expected}")
    for i, expected in enumerate(VECTORS_12):
        got = chaskey(KEY_12, bytes(range(i)), 12)[:8].hex()
        if got != expected:
            raise AssertionError(f"Chaskey-12 mismatch at length {i}: {got} != {expected}")

    runner = sys.argv[1:] or ["lune", "run"]
    output = subprocess.check_output(
        [*runner, "tests/Interop/chaskey.luau"],
        cwd=Path(__file__).resolve().parents[2],
        text=True,
    )
    lines = output.splitlines()
    if len(lines) != 1200:
        raise AssertionError(f"Expected 1200 cases, got {len(lines)}")
    for index, line in enumerate(lines, 1):
        key_hex, msg_hex, got_hex = line.split("|")
        expected_hex = chaskey(bytes.fromhex(key_hex), bytes.fromhex(msg_hex), 12).hex()
        if got_hex != expected_hex:
            raise AssertionError(f"Chaskey-12 interop mismatch on case {index} (len={len(msg_hex) // 2})")
    print(f"Chaskey-8 (64), Chaskey-12 (64), and {len(lines)} random cases matched Python")


if __name__ == "__main__":
    main()
