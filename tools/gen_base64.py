#!/usr/bin/env python3
"""Regenerates the unrolled Base64 loops in src/Encoding.luau and src/EncodingInterpreted.luau.

The native encode loop in src/Encoding.luau uses the 12-bit pair table: one little-endian
u32 load, a byteswap, and two u16 stores per 3 input bytes. The native decode loop collects
invalid bits before a scalar tail.

The interpreter encode loop in src/EncodingInterpreted.luau reads bytes in batches with
string.byte, reuses the 12-bit pair table with arithmetic indexing, and emits four characters
per writeu32. The interpreter decode loop reads characters in batches with string.byte, sums
four 122-entry array tables with FLAG_INVALID_INTERP in bit 29, and emits writeu32.

    python tools/gen_base64.py
    stylua src/Encoding.luau src/EncodingInterpreted.luau
"""

from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
SOURCE = SRC_DIR / "Encoding.luau"
INTERP_SOURCE = SRC_DIR / "EncodingInterpreted.luau"
BEGIN_ENCODE = "-- BEGIN GENERATED: tools/gen_base64.py encode\n"
END_ENCODE = "-- END GENERATED encode\n"
BEGIN_DECODE = "-- BEGIN GENERATED: tools/gen_base64.py decode\n"
END_DECODE = "-- END GENERATED decode\n"
BEGIN_ENCODE_INTERP = "-- BEGIN GENERATED: tools/gen_base64.py encodeInterpreted\n"
END_ENCODE_INTERP = "-- END GENERATED encodeInterpreted\n"
BEGIN_DECODE_INTERP = "-- BEGIN GENERATED: tools/gen_base64.py decodeInterpreted\n"
END_DECODE_INTERP = "-- END GENERATED decodeInterpreted\n"


def at(base: str, offset: int) -> str:
    return base if offset == 0 else f"{base} + {offset}"


# Offsets stay single integers: `outAt + 4 + 2` would cost the interpreter two additions.
def encode_group(indent: str, data_at: str, out_base: str, out_offset: int) -> list[str]:
    return [
        f"{indent}s = byteswap(readu32(data, {data_at}))",
        f"{indent}writeu16(out, {at(out_base, out_offset)}, readu16(pairs, band(rshift(s, 19), 0x1ffe)))",
        f"{indent}writeu16(out, {at(out_base, out_offset + 2)}, readu16(pairs, band(rshift(s, 7), 0x1ffe)))",
    ]


def generated_encode() -> str:
    lines: list[str] = []
    # 48-byte encode chunks: 16 groups. The last group still has a fourth
    # readable byte because a chunk starts only when at least 49 bytes remain.
    lines += [
        "\tif length >= 49 then",
        "\t\tlocal chunks = (length - 1) // 48",
        "\t\tlocal stop = (chunks - 1) * 64",
        "\t\tfor outAt = 0, stop, 64 do",
        "\t\t\tlocal inAt = outAt * 0.75",
    ]
    for g in range(16):
        lines += encode_group("\t\t\t", at("inAt", g * 3), "outAt", g * 4)
    lines += [
        "\t\tend",
        "\t\ti = chunks * 48",
        "\t\tat = chunks * 64",
        "\tend",
        "\twhile i <= length - 13 do",
    ]
    for g in range(4):
        lines += encode_group("\t\t", at("i", g * 3), "at", g * 4)
    lines += [
        "\t\ti += 12",
        "\t\tat += 16",
        "\tend",
    ]
    return "\n".join(lines) + "\n"


def decode_loop(groups: int) -> list[str]:
    step = groups * 4
    lines = [
        f"for offset = i, length - {step + 1}, {step} do",
        "local put = offset * 0.75",
    ]
    for group in range(groups):
        terms = [
            f"readu32(t{k}, lshift(readu8(input, {at('offset', group * 4 + k)}), 2))"
            for k in range(4)
        ]
        lines.append(f"local v{group} = bor({', '.join(terms)})")
        lines.append(f"writeu32(out, {at('put', group * 3)}, v{group})")
        # Fold the flag before decoding the next quartet to shorten the word's live range.
        lines.append(f"invalid = bor(invalid, v{group})")
    lines += [f"i = offset + {step}", "end"]
    return lines


def generated_decode() -> str:
    lines = decode_loop(16) + decode_loop(4)
    return "\n".join(lines) + "\n"


def encode_interp_loop(batch: int) -> list[str]:
    groups = batch // 3
    names = ", ".join(f"b{k}" for k in range(batch))
    lines = [
        f"\twhile i <= length - {batch} do",
        f"\t\tlocal {names} = string.byte(str, i + 1, i + {batch})",
        "\t\tlocal q",
    ]
    for g in range(groups):
        a, b, c = g * 3, g * 3 + 1, g * 3 + 2
        out_at = at("at", g * 4)
        lines.append(f"\t\tq = b{b} // 16")
        lines.append(
            f"\t\tbuffer.writeu32(out, {out_at}, buffer.readu16(pairs, b{a} * 32 + q * 2)"
            f" + buffer.readu16(pairs, (b{b} - q * 16) * 512 + b{c} * 2) * 65536)"
        )
    lines += [
        f"\t\ti += {batch}",
        f"\t\tat += {groups * 4}",
        "\tend",
    ]
    return lines


def generated_encode_interp() -> str:
    lines: list[str] = []
    for batch in (48, 12):
        lines += encode_interp_loop(batch)
    return "\n".join(lines) + "\n"


# With FLAG_INVALID_INTERP = 0x20000000, the largest sum of 16 valid quartets is
# 16 * 0x00ffffff = 0x0ffffff0 < 0x20000000, while any invalid char in 1..122 adds
# at least 0x20000000. Four invalid chars give 0x80000000 <= 0xffffffff for writeu32,
# and 16 all-invalid quartets sum to 2^35 << 2^53 (exact in double).
def decode_interp_loop(batch: int) -> list[str]:
    groups = batch // 4
    names = ", ".join(f"c{k}" for k in range(batch))
    lines = [
        f"\tfor offset = i, length - {batch + 1}, {batch} do",
        f"\t\tlocal {names} = string.byte(text, offset + 1, offset + {batch})",
        "\t\tlocal put = offset * 0.75",
    ]
    for g in range(groups):
        a = g * 4
        out_at = at("put", g * 3)
        lines.append(
            f"\t\tlocal v{g} = t0[c{a}] + t1[c{a + 1}] + t2[c{a + 2}] + t3[c{a + 3}]"
        )
        lines.append(f"\t\tbuffer.writeu32(out, {out_at}, v{g})")
    check = " + ".join(f"v{g}" for g in range(groups))
    lines += [
        f"\t\tif {check} >= FLAG_INVALID_INTERP then",
        "\t\t\treturn offset, FLAG_INVALID_INTERP",
        "\t\tend",
        f"\t\ti = offset + {batch}",
        "\tend",
    ]
    return lines


def generated_decode_interp() -> str:
    lines: list[str] = []
    for batch in (64, 16):
        lines += decode_interp_loop(batch)
    return "\n".join(lines) + "\n"


def splice(text: str, begin: str, end: str, body: str, name: str) -> str:
    if begin not in text or end not in text:
        raise SystemExit(f"{name} is missing {begin.strip()}")
    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    return head + begin + body + end + tail


def main() -> None:
    text = SOURCE.read_text(encoding="utf-8")
    text = splice(text, BEGIN_ENCODE, END_ENCODE, generated_encode(), SOURCE.name)
    text = splice(text, BEGIN_DECODE, END_DECODE, generated_decode(), SOURCE.name)
    SOURCE.write_text(text, encoding="utf-8", newline="\n")

    interp = INTERP_SOURCE.read_text(encoding="utf-8")
    interp = splice(
        interp,
        BEGIN_ENCODE_INTERP,
        END_ENCODE_INTERP,
        generated_encode_interp(),
        INTERP_SOURCE.name,
    )
    interp = splice(
        interp,
        BEGIN_DECODE_INTERP,
        END_DECODE_INTERP,
        generated_decode_interp(),
        INTERP_SOURCE.name,
    )
    INTERP_SOURCE.write_text(interp, encoding="utf-8", newline="\n")
    print("Generated unrolled Base64 loops in src/Encoding.luau and src/EncodingInterpreted.luau")


if __name__ == "__main__":
    main()
