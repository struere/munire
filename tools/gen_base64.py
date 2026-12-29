#!/usr/bin/env python3
"""Regenerates the unrolled Base64 loops in src/Encoding.luau.

Encode uses the 12-bit pair table: one little-endian u32 load, a byteswap, and two
u16 stores per 3 input bytes. Decode collects invalid bits before a scalar tail.

    python tools/gen_base64.py
    stylua src/Encoding.luau
"""

from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent / "src" / "Encoding.luau"
BEGIN_ENCODE = "-- BEGIN GENERATED: tools/gen_base64.py encode\n"
END_ENCODE = "-- END GENERATED encode\n"
BEGIN_DECODE = "-- BEGIN GENERATED: tools/gen_base64.py decode\n"
END_DECODE = "-- END GENERATED decode\n"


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


def splice(text: str, begin: str, end: str, body: str) -> str:
    if begin not in text or end not in text:
        raise SystemExit(f"Encoding.luau is missing {begin.strip()}")
    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    return head + begin + body + end + tail


def main() -> None:
    text = SOURCE.read_text(encoding="utf-8")
    text = splice(text, BEGIN_ENCODE, END_ENCODE, generated_encode())
    text = splice(text, BEGIN_DECODE, END_DECODE, generated_decode())
    SOURCE.write_text(text, encoding="utf-8", newline="\n")
    print("Generated unrolled Base64 loops in src/Encoding.luau")


if __name__ == "__main__":
    main()
