//! Generates known-answer AEAD vectors for ChaCha8-Poly1305, ChaCha12-Poly1305,
//! and ChaCha20-Poly1305 using RustCrypto `chacha20poly1305 =0.11.0` (`reduced-round`).
//!
//! Run from `tests/Interop/chacha_reduced`:
//!   cargo run --release > ../chacha_reduced_vectors.json

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha12Poly1305, ChaCha20Poly1305, ChaCha8Poly1305,
};

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i.wrapping_mul(37)) as u8))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn seal_with<C: Aead + KeyInit>(key: &[u8], nonce: &[u8], pt: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = C::new_from_slice(key).expect("32-byte key");
    let nonce = chacha20poly1305::aead::Nonce::<C>::try_from(nonce).expect("12-byte nonce");
    cipher
        .encrypt(&nonce, Payload { msg: pt, aad })
        .expect("encrypt")
}

struct Case {
    label: String,
    key: Vec<u8>,
    nonce: Vec<u8>,
    aad: Vec<u8>,
    pt: Vec<u8>,
}

fn main() {
    let mut cases: Vec<Case> = Vec::new();

    // RFC 8439 section 2.8.2 inputs
    cases.push(Case {
        label: "rfc8439-2.8.2".into(),
        key: unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"),
        nonce: unhex("070000004041424344454647"),
        aad: unhex("50515253c0c1c2c3c4c5c6c7"),
        pt: b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec(),
    });

    // RFC 8439 appendix A.5 inputs
    cases.push(Case {
        label: "rfc8439-A.5".into(),
        key: unhex("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0"),
        nonce: unhex("000000000102030405060708"),
        aad: unhex("f33388860000000000004e91"),
        pt: unhex(concat!(
            "496e7465726e65742d4472616674732061726520647261667420646f63756d656e74732076616c696420666f72206120",
            "6d6178696d756d206f6620736978206d6f6e74687320616e64206d617920626520757064617465642c207265706c6163",
            "65642c206f72206f62736f6c65746564206279206f7468657220646f63756d656e747320617420616e792074696d652e",
            "20497420697320696e617070726f70726961746520746f2075736520496e7465726e65742d4472616674732061732072",
            "65666572656e6365206d6174657269616c206f7220746f2063697465207468656d206f74686572207468616e20617320",
            "2fe2809c776f726b20696e2070726f67726573732e2fe2809d"
        )),
    });

    // Edge-case plaintext lengths with varied aad lengths including Poly1305 batch threshold (256).
    let pt_lens = [0usize, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1024];
    for (idx, &pt_len) in pt_lens.iter().enumerate() {
        let aad_len = [0usize, 1, 15, 16, 17][idx % 5];
        let mut nonce = pattern(12, 0x20 + idx as u8);
        nonce[0] = (pt_len & 0xff) as u8;
        nonce[1] = ((pt_len >> 8) & 0xff) as u8;
        nonce[2] = aad_len as u8;
        cases.push(Case {
            label: format!("edge-pt{pt_len}-aad{aad_len}"),
            key: pattern(32, 0x10 + idx as u8),
            nonce,
            aad: pattern(aad_len, 0x60 + idx as u8),
            pt: pattern(pt_len, 0x90 + idx as u8),
        });
    }

    // Batch threshold crossing via aad + pt == 255, 256, 257
    for &(pt_len, aad_len) in &[(240usize, 15usize), (240, 16), (240, 17)] {
        let mut nonce = pattern(12, 0x80);
        nonce[0] = pt_len as u8;
        nonce[1] = aad_len as u8;
        cases.push(Case {
            label: format!("batch-pt{pt_len}-aad{aad_len}"),
            key: pattern(32, 0xa5),
            nonce,
            aad: pattern(aad_len, 0x5a),
            pt: pattern(pt_len, 0x3c),
        });
    }

    println!("{{");
    println!("  \"source\": \"RustCrypto chacha20poly1305 =0.11.0 (features = [\\\"reduced-round\\\"])\",");
    println!("  \"vectors\": [");
    for (i, c) in cases.iter().enumerate() {
        let s8 = seal_with::<ChaCha8Poly1305>(&c.key, &c.nonce, &c.pt, &c.aad);
        let s12 = seal_with::<ChaCha12Poly1305>(&c.key, &c.nonce, &c.pt, &c.aad);
        let s20 = seal_with::<ChaCha20Poly1305>(&c.key, &c.nonce, &c.pt, &c.aad);
        let comma = if i + 1 == cases.len() { "" } else { "," };
        println!("    {{");
        println!("      \"label\": \"{}\",", c.label);
        println!("      \"key\": \"{}\",", hex(&c.key));
        println!("      \"nonce\": \"{}\",", hex(&c.nonce));
        println!("      \"aad\": \"{}\",", hex(&c.aad));
        println!("      \"pt\": \"{}\",", hex(&c.pt));
        println!("      \"sealed8\": \"{}\",", hex(&s8));
        println!("      \"sealed12\": \"{}\",", hex(&s12));
        println!("      \"sealed20\": \"{}\"", hex(&s20));
        println!("    }}{}", comma);
    }
    println!("  ]");
    println!("}}");
}
