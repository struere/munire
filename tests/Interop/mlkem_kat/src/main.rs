//! Generates FIPS 203 reference vectors for Munire using RustCrypto ML-KEM.

use std::fmt::Write;

// The fixtures use the FIPS 203 expanded key encoding.
#[allow(deprecated)]
use ml_kem::ExpandedKeyEncoding;
use ml_kem::{Decapsulate, DecapsulationKey, KeyExport, MlKem1024, MlKem512, MlKem768};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

const CASES: usize = 10;

fn shake256(parts: &[&[u8]], output: &mut [u8]) {
    let mut hash = Shake256::default();
    for part in parts {
        hash.update(part);
    }
    hash.finalize_xof().read(output);
}

fn inputs(set: &str, index: usize) -> [u8; 96] {
    match index {
        0 => [0; 96],
        1 => [0xff; 96],
        _ => {
            let mut output = [0; 96];
            let label = format!("munire ml-kem kat v1/{set}/{index}");
            shake256(&[label.as_bytes()], &mut output);
            output
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(output, "{byte:02x}").unwrap();
    }
    output
}

fn print_case(fields: &[(&str, &[u8])], index: usize) {
    println!("    {{");
    for (i, (name, bytes)) in fields.iter().enumerate() {
        let comma = if i + 1 == fields.len() { "" } else { "," };
        println!("      \"{name}\": \"{}\"{comma}", hex(bytes));
    }
    let comma = if index + 1 == CASES { "" } else { "," };
    println!("    }}{comma}");
}

// Use concrete RustCrypto parameter types for its deterministic test APIs.
macro_rules! print_set {
    ($set:literal, $parameter:ty, $comma:literal) => {{
        println!("  \"{}\": [", $set);
        for index in 0..CASES {
            let input = inputs($set, index);
            let (seed, m) = input.split_at(64);
            let (d, z) = seed.split_at(32);
            let key = DecapsulationKey::<$parameter>::from_seed(seed.try_into().unwrap());
            let ek = key.encapsulation_key();
            let (c, k) = ek.encapsulate_deterministic(&m.try_into().unwrap());

            // Round-trip the expanded key that the fixture actually exports.
            #[allow(deprecated)]
            let dk = key.to_expanded_bytes();
            #[allow(deprecated)]
            let decoded = DecapsulationKey::<$parameter>::from_expanded_bytes(&dk).unwrap();
            assert_eq!(decoded.decapsulate(&c), k, "ML-KEM-{} case {index}", $set);

            let mut c_bad = c;
            let offset = index * (c_bad.len() - 1) / (CASES - 1);
            c_bad[offset] ^= (index + 1) as u8;
            let k_bad = decoded.decapsulate(&c_bad);
            let mut expected_bad = [0; 32];
            shake256(&[z, &c_bad], &mut expected_bad);
            assert_ne!(k_bad, k, "ML-KEM-{} case {index}", $set);
            assert_eq!(
                k_bad.as_slice(),
                expected_bad,
                "ML-KEM-{} case {index}",
                $set
            );

            print_case(
                &[
                    ("d", d),
                    ("z", z),
                    ("ek", &ek.to_bytes()),
                    ("dk", &dk),
                    ("m", m),
                    ("c", &c),
                    ("k", &k),
                    ("c_bad", &c_bad),
                    ("k_bad", &k_bad),
                ],
                index,
            );
        }
        println!("  ]{}", $comma);
    }};
}

fn main() {
    println!("{{");
    print_set!("512", MlKem512, ",");
    print_set!("768", MlKem768, ",");
    print_set!("1024", MlKem1024, "");
    println!("}}");
}
