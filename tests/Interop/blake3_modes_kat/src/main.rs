//! Generates deterministic reference vectors for Munire's BLAKE3 modes
//! (XOF, keyed_hash, derive_key, streaming keyed/derive) using `blake3 =1.8.9`.
//!
//! Run from `tests/Interop/blake3_modes_kat`:
//!   cargo run --quiet --release --offline > ../blake3_modes_kat_vectors.json

const OFFICIAL_KEY: &[u8; 32] = b"whats the Elvish word for friend";
const OFFICIAL_CONTEXT: &str = "BLAKE3 2019-12-27 16:29:52 test vectors context";
const OFFICIAL_INPUT_LENS: &[usize] = &[
    0, 1, 2, 3, 4, 5, 6, 7, 8, 63, 64, 65, 127, 128, 129, 1023, 1024, 1025, 2048, 2049, 3072,
    3073, 4096, 4097, 5120, 5121, 6144, 6145, 7168, 7169, 8192, 8193, 16384, 31744, 102400,
];
const OFFICIAL_OUT_LEN: usize = 131;

const EXTRA_INPUT_LENS: &[usize] = &[0, 64, 1025];
const EXTRA_OUT_LENS: &[usize] = &[0, 1, 31, 32, 33, 63, 64, 65, 127, 128, 129, 1000];

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    // Official BLAKE3 test vectors use byte i = i % 251 (with seed 0).
    (0..len).map(|i| ((i + seed as usize) % 251) as u8).collect()
}

fn binary_bytes(len: usize, seed: u8) -> Vec<u8> {
    // Covers 0x00..0xFF including non-UTF-8 byte values.
    (0..len)
        .map(|i| (i.wrapping_mul(173).wrapping_add(seed as usize) & 0xFF) as u8)
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn xof_hex(mut reader: blake3::OutputReader, len: usize) -> String {
    let mut out = vec![0u8; len];
    reader.fill(&mut out);
    hex(&out)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    out
}

// Wraps blake3::Hasher::new_derive_key for arbitrary UTF-8 contexts.
fn derive_key_raw(context: &str, material: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; out_len];
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(material);
    hasher.finalize_xof().fill(&mut out);
    out
}

fn self_check() {
    // Official BLAKE3 empty-input digest (first 32 bytes).
    assert_eq!(
        hex(blake3::hash(b"").as_bytes()),
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    );
    // Ensure derive_key_raw agrees with blake3::derive_key on the first 32 bytes.
    let expected = blake3::derive_key(OFFICIAL_CONTEXT, b"self-check");
    assert_eq!(
        derive_key_raw(OFFICIAL_CONTEXT, b"self-check", 32).as_slice(),
        expected.as_slice()
    );
}

fn main() {
    self_check();

    // 1. Official BLAKE3 test vectors (131-byte extended outputs).
    let mut official_entries = Vec::with_capacity(OFFICIAL_INPUT_LENS.len());
    for &input_len in OFFICIAL_INPUT_LENS {
        let input = pattern(input_len, 0);

        let mut h = blake3::Hasher::new();
        h.update(&input);
        let hash_hex = xof_hex(h.finalize_xof(), OFFICIAL_OUT_LEN);

        let mut kh = blake3::Hasher::new_keyed(OFFICIAL_KEY);
        kh.update(&input);
        let keyed_hex = xof_hex(kh.finalize_xof(), OFFICIAL_OUT_LEN);

        let mut dh = blake3::Hasher::new_derive_key(OFFICIAL_CONTEXT);
        dh.update(&input);
        let derive_hex = xof_hex(dh.finalize_xof(), OFFICIAL_OUT_LEN);

        official_entries.push((input_len, hash_hex, keyed_hex, derive_hex));
    }

    // 2. Extra output-length cases for each mode.
    let mut length_entries = Vec::new();
    for mode in ["hash", "keyed_hash", "derive_key"] {
        for &input_len in EXTRA_INPUT_LENS {
            let input = pattern(input_len, 0);
            for &out_len in EXTRA_OUT_LENS {
                let out_hex = match mode {
                    "hash" => {
                        let mut h = blake3::Hasher::new();
                        h.update(&input);
                        xof_hex(h.finalize_xof(), out_len)
                    }
                    "keyed_hash" => {
                        let mut h = blake3::Hasher::new_keyed(OFFICIAL_KEY);
                        h.update(&input);
                        xof_hex(h.finalize_xof(), out_len)
                    }
                    "derive_key" => {
                        let mut h = blake3::Hasher::new_derive_key(OFFICIAL_CONTEXT);
                        h.update(&input);
                        xof_hex(h.finalize_xof(), out_len)
                    }
                    _ => unreachable!(),
                };
                length_entries.push((mode, input_len, out_len, out_hex));
            }
        }
    }

    // 3. Context-length and non-ASCII UTF-8 context cases for derive_key.
    let bin_key: [u8; 32] = core::array::from_fn(|i| ((i * 173 + 91) & 0xFF) as u8);
    let utf8_ctx = "munire café—日本語—🔑 v1".to_string();
    let context_specs: Vec<(&str, String, usize, usize)> = vec![
        ("empty-ctx-empty-mat", String::new(), 0, 65),
        ("empty-ctx-64-mat", String::new(), 64, 65),
        ("empty-ctx-1025-mat", String::new(), 1025, 65),
        ("len-1-ctx", "x".to_string(), 129, 65),
        ("len-63-ctx", "a".repeat(63), 129, 65),
        ("len-64-ctx", "b".repeat(64), 129, 65),
        ("len-65-ctx", "c".repeat(65), 129, 65),
        ("len-1024-ctx", "d".repeat(1024), 129, 65),
        ("len-1025-ctx", "e".repeat(1025), 0, 65),
        ("len-1025-ctx-1025-mat", "e".repeat(1025), 1025, 65),
        ("len-2049-ctx", "f".repeat(2049), 129, 65),
        ("utf8-non-ascii-ctx", utf8_ctx, 130, 65),
    ];
    let mut context_entries = Vec::with_capacity(context_specs.len());
    for (name, ctx, mat_len, out_len) in &context_specs {
        let mat = binary_bytes(*mat_len, 0x19);
        let out = derive_key_raw(ctx, &mat, *out_len);
        context_entries.push((*name, hex(ctx.as_bytes()), *mat_len, *out_len, hex(&out)));
    }

    // 4. Streaming split-point cases for keyed_hash and derive_key.
    let split_specs: Vec<(&str, &str, bool, Vec<u8>, Vec<usize>)> = vec![
        ("keyed-empty-splits", "keyed", false, vec![], vec![0, 0, 0]),
        (
            "keyed-block-chunk-splits",
            "keyed",
            false,
            vec![],
            vec![0, 1, 63, 0, 1, 959, 0, 1, 1023, 1],
        ),
        (
            "keyed-aligned-splits",
            "keyed",
            false,
            vec![],
            vec![64, 64, 896, 1, 1024],
        ),
        (
            "keyed-multi-chunk-splits",
            "keyed",
            true,
            vec![],
            vec![1024, 1024, 1024, 1],
        ),
        (
            "keyed-unaligned-33",
            "keyed",
            true,
            vec![],
            vec![33, 33, 33, 33],
        ),
        ("derive-empty-splits", "derive", false, OFFICIAL_CONTEXT.as_bytes().to_vec(), vec![0, 0, 0]),
        (
            "derive-block-chunk-splits",
            "derive",
            false,
            OFFICIAL_CONTEXT.as_bytes().to_vec(),
            vec![0, 1, 63, 0, 1, 959, 0, 1, 1023, 1],
        ),
        (
            "derive-chunk-boundary",
            "derive",
            false,
            vec![],
            vec![1023, 1, 1],
        ),
        (
            "derive-long-ctx-splits",
            "derive",
            false,
            vec![b'g'; 1025],
            vec![512, 512, 512, 512, 512],
        ),
    ];
    let mut split_entries = Vec::with_capacity(split_specs.len());
    for (name, mode, use_bin_key, ctx, splits) in &split_specs {
        let total: usize = splits.iter().sum();
        let input = pattern(total, 0);
        let key_used = if *use_bin_key { &bin_key } else { OFFICIAL_KEY };
        let expected_hex = match *mode {
            "keyed" => {
                let mut h = blake3::Hasher::new_keyed(key_used);
                let mut off = 0;
                for &sz in splits {
                    h.update(&input[off..off + sz]);
                    off += sz;
                }
                let out = h.finalize();
                // Cross-check against one-shot.
                assert_eq!(out, blake3::keyed_hash(key_used, &input));
                hex(out.as_bytes())
            }
            "derive" => {
                let mut h = blake3::Hasher::new_derive_key(
                    std::str::from_utf8(ctx).expect("utf-8 ctx in split spec"),
                );
                let mut off = 0;
                for &sz in splits {
                    h.update(&input[off..off + sz]);
                    off += sz;
                }
                let out = h.finalize();
                let mut one_shot = blake3::Hasher::new_derive_key(
                    std::str::from_utf8(ctx).expect("utf-8 ctx in split spec"),
                );
                one_shot.update(&input);
                assert_eq!(out, one_shot.finalize());
                hex(out.as_bytes())
            }
            _ => unreachable!(),
        };
        split_entries.push((
            *name,
            *mode,
            if *mode == "keyed" { hex(key_used) } else { String::new() },
            if *mode == "derive" { hex(ctx) } else { String::new() },
            splits.clone(),
            expected_hex,
        ));
    }

    // Emit JSON.
    println!("{{");
    println!("  \"source\": \"Rust blake3 =1.8.9\",");
    println!("  \"key\": \"{}\",", hex(OFFICIAL_KEY));
    println!(
        "  \"key_ascii\": \"{}\",",
        json_escape(std::str::from_utf8(OFFICIAL_KEY).unwrap())
    );
    println!("  \"context_string\": \"{}\",", json_escape(OFFICIAL_CONTEXT));
    println!("  \"context\": \"{}\",", hex(OFFICIAL_CONTEXT.as_bytes()));
    println!("  \"binary_key\": \"{}\",", hex(&bin_key));
    println!("  \"official_out_len\": {},", OFFICIAL_OUT_LEN);

    println!("  \"cases\": [");
    for (i, (input_len, h_hex, k_hex, d_hex)) in official_entries.iter().enumerate() {
        let comma = if i + 1 == official_entries.len() { "" } else { "," };
        println!("    {{");
        println!("      \"input_len\": {},", input_len);
        println!("      \"hash\": \"{}\",", h_hex);
        println!("      \"keyed_hash\": \"{}\",", k_hex);
        println!("      \"derive_key\": \"{}\"", d_hex);
        println!("    }}{}", comma);
    }
    println!("  ],");

    println!("  \"length_cases\": [");
    for (i, (mode, input_len, out_len, out_hex)) in length_entries.iter().enumerate() {
        let comma = if i + 1 == length_entries.len() { "" } else { "," };
        println!(
            "    {{ \"mode\": \"{}\", \"input_len\": {}, \"out_len\": {}, \"expected\": \"{}\" }}{}",
            mode, input_len, out_len, out_hex, comma
        );
    }
    println!("  ],");

    println!("  \"context_cases\": [");
    for (i, (name, ctx_hex, mat_len, out_len, out_hex)) in context_entries.iter().enumerate() {
        let comma = if i + 1 == context_entries.len() { "" } else { "," };
        println!(
            "    {{ \"name\": \"{}\", \"context\": \"{}\", \"material_len\": {}, \"out_len\": {}, \"expected\": \"{}\" }}{}",
            json_escape(name), ctx_hex, mat_len, out_len, out_hex, comma
        );
    }
    println!("  ],");

    println!("  \"split_cases\": [");
    for (i, (name, mode, key_hex, ctx_hex, splits, exp_hex)) in split_entries.iter().enumerate() {
        let comma = if i + 1 == split_entries.len() { "" } else { "," };
        let splits_str = splits
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "    {{ \"name\": \"{}\", \"mode\": \"{}\", \"key\": \"{}\", \"context\": \"{}\", \"splits\": [{}], \"expected\": \"{}\" }}{}",
            json_escape(name), mode, key_hex, ctx_hex, splits_str, exp_hex, comma
        );
    }
    println!("  ]");
    println!("}}");
}
