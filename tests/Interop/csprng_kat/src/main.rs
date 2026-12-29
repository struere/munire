//! Generates deterministic reference vectors for Munire's CSPRNG (`munire csprng v1`)
//! using `blake3 =1.8.9` and RustCrypto `chacha20 =0.10.2`.
//!
//! Run from `tests/Interop/csprng_kat`:
//!   cargo run --quiet --release > ../csprng_kat_vectors.json

use chacha20::{
    cipher::{KeyIvInit, StreamCipher},
    ChaCha20, Key, Nonce,
};

const POOL: usize = 992;
const LABEL: &[u8] = b"munire csprng v1";
const MAX_SAFE: i64 = 1i64 << 53;

#[derive(Default)]
struct RejectCounts {
    lemire: u64,
    mask32: u64,
    mask53: u64,
}

struct Csprng {
    key: [u8; 32],
    pool: [u8; POOL],
    pos: usize,
    rejects: RejectCounts,
}

impl Csprng {
    fn from_seed(seed: &[u8]) -> Self {
        let mut g = Self {
            key: [0u8; 32],
            pool: [0u8; POOL],
            pos: POOL,
            rejects: RejectCounts::default(),
        };
        g.reseed(&[seed]);
        g
    }

    fn reseed(&mut self, parts: &[&[u8]]) {
        assert!(!parts.is_empty());
        let mut hasher = blake3::Hasher::new();
        hasher.update(LABEL);
        hasher.update(&self.key);
        for part in parts {
            let len: u32 = part.len().try_into().expect("part length < 2^32");
            hasher.update(&len.to_le_bytes());
            hasher.update(part);
        }
        self.key = *hasher.finalize().as_bytes();
        self.pool.fill(0);
        self.pos = POOL;
    }

    fn refill(&mut self) {
        let mut block = [0u8; 1024];
        let key = Key::from(self.key);
        let nonce = Nonce::from([0u8; 12]);
        let mut cipher = ChaCha20::new(&key, &nonce);
        cipher.apply_keystream(&mut block);
        self.key.copy_from_slice(&block[..32]);
        self.pool.copy_from_slice(&block[32..]);
        self.pos = 0;
    }

    fn take(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        if n == 0 {
            return out;
        }
        while out.len() < n {
            if self.pos == POOL {
                self.refill();
            }
            let avail = POOL - self.pos;
            let count = (n - out.len()).min(avail);
            out.extend_from_slice(&self.pool[self.pos..self.pos + count]);
            self.pool[self.pos..self.pos + count].fill(0);
            self.pos += count;
        }
        out
    }

    fn word4(&mut self) -> u32 {
        if POOL - self.pos < 4 {
            self.pool[self.pos..].fill(0);
            self.refill();
        }
        let b = self.take(4);
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }

    fn word8(&mut self) -> (u32, u32) {
        if POOL - self.pos < 8 {
            self.pool[self.pos..].fill(0);
            self.refill();
        }
        let b = self.take(8);
        let lo = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let hi = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
        (lo, hi)
    }

    fn next_number_bits(&mut self) -> u64 {
        let (lo, hi) = self.word8();
        (((hi >> 11) as u64) << 32) | (lo as u64)
    }

    fn next_integer(&mut self, min: i64, max: i64) -> i64 {
        assert!((-MAX_SAFE..=MAX_SAFE).contains(&min));
        assert!((-MAX_SAFE..=MAX_SAFE).contains(&max));
        assert!(min <= max);
        let diff = (max as i128) - (min as i128);
        assert!(diff < (MAX_SAFE as i128));
        let range = (diff + 1) as u64;

        if range == 1 {
            return min;
        }
        if range <= (1u64 << 21) {
            let thresh = (1u64 << 32) % range;
            loop {
                let u = self.word4() as u64;
                let m = u * range;
                let low = m & 0xffff_ffff;
                if low >= thresh {
                    return ((min as i128) + ((m >> 32) as i128)) as i64;
                }
                self.rejects.lemire += 1;
            }
        }
        if range <= (1u64 << 32) {
            let k = 64 - (range - 1).leading_zeros();
            let mask = if k == 32 { u32::MAX } else { (1u32 << k) - 1 };
            loop {
                let v = (self.word4() & mask) as u64;
                if v < range {
                    return ((min as i128) + (v as i128)) as i64;
                }
                self.rejects.mask32 += 1;
            }
        }
        let k = (64 - (range - 1).leading_zeros()) - 32;
        assert!((1..=21).contains(&k));
        let hi_mask = (1u32 << k) - 1;
        loop {
            let (lo, hi) = self.word8();
            let v = (((hi & hi_mask) as u64) << 32) | (lo as u64);
            if v < range {
                return ((min as i128) + (v as i128)) as i64;
            }
            self.rejects.mask53 += 1;
        }
    }

    fn shuffle(&mut self, n: usize) -> Vec<usize> {
        let mut a: Vec<usize> = (1..=n).collect();
        if n <= 1 {
            return a;
        }
        for i in (2..=n).rev() {
            let j = self.next_integer(1, i as i64) as usize;
            a.swap(i - 1, j - 1);
        }
        a
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i.wrapping_mul(173)) as u8))
        .collect()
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

enum Op {
    Bytes(usize),
    Number,
    Integer(i64, i64),
    Shuffle(usize),
    Reseed(Vec<u8>),
}

struct Script {
    name: &'static str,
    comment: &'static str,
    seed: Vec<u8>,
    ops: Vec<Op>,
}

fn self_check_primitives() {
    // Official BLAKE3 empty-input digest.
    let empty_hash = blake3::hash(b"");
    assert_eq!(
        hex(empty_hash.as_bytes()),
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    );
    // RFC 8439 section 2.3.2 keystream block at counter 1.
    let key_bytes: [u8; 32] = core::array::from_fn(|i| i as u8);
    let nonce_bytes: [u8; 12] = [0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00];
    let mut block = [0u8; 64];
    let mut cipher = ChaCha20::new(&Key::from(key_bytes), &Nonce::from(nonce_bytes));
    // Skip block 0, verify block 1.
    cipher.apply_keystream(&mut block);
    block.fill(0);
    cipher.apply_keystream(&mut block);
    assert_eq!(
        hex(&block[..8]),
        "10f1e7e4d13b5915"
    );
}

fn build_scripts() -> Vec<Script> {
    let mut scripts = Vec::new();

    // 1. Empty seed, bytes 0 at start (no refill), small boundary lengths.
    scripts.push(Script {
        name: "empty-seed-basics",
        comment: "Empty seed; bytes 0 at start and mid-pool; bytes 1, 31, 32, 33; number; trivial integers",
        seed: vec![],
        ops: vec![
            Op::Bytes(0),
            Op::Bytes(1),
            Op::Bytes(31),
            Op::Bytes(32),
            Op::Bytes(33),
            Op::Bytes(0),
            Op::Number,
            Op::Integer(1, 1),
            Op::Integer(0, 0),
        ],
    });

    // 2. 1-byte seed.
    scripts.push(Script {
        name: "one-byte-seed",
        comment: "Single-byte seed with bytes, number, small integers, shuffle 2",
        seed: vec![0x42],
        ops: vec![
            Op::Bytes(10),
            Op::Number,
            Op::Integer(0, 1),
            Op::Integer(0, 2),
            Op::Integer(0, 99),
            Op::Shuffle(2),
            Op::Bytes(16),
        ],
    });

    // 3. 32-byte seed, exact refill boundary at 991 + 1 = 992.
    scripts.push(Script {
        name: "seed-32-refill-exact",
        comment: "32-byte seed; 991 + 1 fills pool exactly; bytes 0 does not refill",
        seed: pattern(32, 0x11),
        ops: vec![
            Op::Bytes(991),
            Op::Bytes(1),
            Op::Bytes(0),
            Op::Bytes(1),
            Op::Number,
            Op::Bytes(32),
        ],
    });

    // 4. 100-byte seed (BLAKE3 message > 64-byte block), pool boundary 992 / 993.
    scripts.push(Script {
        name: "seed-100-pool-straddle",
        comment: "100-byte seed (BLAKE3 > 64B block); bytes 992 then 993",
        seed: pattern(100, 0x55),
        ops: vec![
            Op::Bytes(992),
            Op::Bytes(993),
            Op::Number,
            Op::Integer(-50, 49),
        ],
    });

    // 5. Long seed & reseed crossing BLAKE3 1024-byte chunk boundary.
    scripts.push(Script {
        name: "long-seed-blake3-chunk",
        comment: "1000-byte seed (1052B BLAKE3 input) and 1200-byte reseed crossing 1024B chunk boundary",
        seed: pattern(1000, 0x33),
        ops: vec![
            Op::Bytes(64),
            Op::Number,
            Op::Integer(0, 99),
            Op::Reseed(pattern(1200, 0x77)),
            Op::Bytes(64),
        ],
    });

    // 6. Multi-refill large byte draws (2000 and 5000).
    scripts.push(Script {
        name: "large-bytes-2000-5000",
        comment: "Multi-refill byte draws of 2000 and 5000 bytes",
        seed: b"large".to_vec(),
        ops: vec![
            Op::Bytes(2000),
            Op::Bytes(5000),
            Op::Bytes(32),
            Op::Number,
        ],
    });

    // 7. Discard rule for word(4) after remainders 1, 2, 3, and exact 4.
    scripts.push(Script {
        name: "word4-discard-alignments",
        comment: "word(4) after 1, 2, 3 remaining bytes (discard + refill) and 4 remaining bytes (no discard)",
        seed: b"w4-align".to_vec(),
        ops: vec![
            Op::Bytes(991),
            Op::Integer(0, 99),
            Op::Bytes(16),
            Op::Reseed(b"r1".to_vec()),
            Op::Bytes(990),
            Op::Integer(0, 99),
            Op::Bytes(16),
            Op::Reseed(b"r2".to_vec()),
            Op::Bytes(989),
            Op::Integer(0, 99),
            Op::Bytes(16),
            Op::Reseed(b"r3".to_vec()),
            Op::Bytes(988),
            Op::Integer(0, 99),
            Op::Bytes(16),
        ],
    });

    // 8. Discard rule for word(8) after remainders 1..8 bytes.
    scripts.push(Script {
        name: "word8-discard-alignments",
        comment: "word(8) after 1..7 remaining bytes (discard + refill) and 8 remaining bytes (no discard)",
        seed: b"w8-align".to_vec(),
        ops: vec![
            Op::Bytes(991),
            Op::Number,
            Op::Reseed(b"a1".to_vec()),
            Op::Bytes(990),
            Op::Number,
            Op::Reseed(b"a2".to_vec()),
            Op::Bytes(989),
            Op::Number,
            Op::Reseed(b"a3".to_vec()),
            Op::Bytes(988),
            Op::Integer(0, 1i64 << 32),
            Op::Reseed(b"a4".to_vec()),
            Op::Bytes(987),
            Op::Number,
            Op::Reseed(b"a5".to_vec()),
            Op::Bytes(986),
            Op::Number,
            Op::Reseed(b"a6".to_vec()),
            Op::Bytes(985),
            Op::Number,
            Op::Reseed(b"a7".to_vec()),
            Op::Bytes(984),
            Op::Number,
            Op::Bytes(8),
        ],
    });

    // 9. Small, trivial, signed, and exact 2^21 integer bounds.
    scripts.push(Script {
        name: "integer-small-and-signed",
        comment: "range=1 including +-2^53; ranges 2, 3, 100, 2^21; negative and mixed-sign bounds",
        seed: b"int-small".to_vec(),
        ops: vec![
            Op::Integer(7, 7),
            Op::Integer(-7, -7),
            Op::Integer(MAX_SAFE, MAX_SAFE),
            Op::Integer(-MAX_SAFE, -MAX_SAFE),
            Op::Bytes(4),
            Op::Integer(0, 1),
            Op::Integer(0, 2),
            Op::Integer(0, 99),
            Op::Integer(-50, -10),
            Op::Integer(-50, 49),
            Op::Integer(0, (1i64 << 21) - 1),
            Op::Integer(-1048576, 1048575),
        ],
    });

    // 10. Lemire rejection (branch 2 <= range <= 2^21) triggered deterministically.
    scripts.push(Script {
        name: "integer-lemire-rejection",
        comment: "Seeds chosen so Lemire branch (range = 2096129) rejects on the first draw",
        seed: b"lemire-1938".to_vec(),
        ops: vec![
            Op::Integer(0, 2_096_128),
            Op::Bytes(8),
            Op::Reseed(b"second".to_vec()),
            Op::Integer(0, 2_096_128),
            Op::Integer(0, 2_096_128),
            Op::Integer(0, 2_096_128),
            Op::Bytes(16),
        ],
    });

    // 11. Second Lemire rejection script using another known-rejecting seed.
    scripts.push(Script {
        name: "integer-lemire-rejection-2",
        comment: "Second Lemire rejection case (seed 'lemire-7470', range = 2096129)",
        seed: b"lemire-7470".to_vec(),
        ops: vec![
            Op::Integer(0, 2_096_128),
            Op::Bytes(12),
            Op::Integer(-1_000_000, 1_096_128),
            Op::Bytes(4),
        ],
    });

    // 12. 32-bit masked rejection branch (2^21 < range <= 2^32).
    let mut ops32 = Vec::new();
    for _ in 0..8 {
        ops32.push(Op::Integer(0, 1i64 << 21)); // range = 2^21 + 1 (~50% reject)
    }
    for _ in 0..6 {
        ops32.push(Op::Integer(0, 1i64 << 31)); // range = 2^31 + 1 (~50% reject)
    }
    ops32.push(Op::Integer(0, (1i64 << 32) - 1)); // range = 2^32 (no reject)
    ops32.push(Op::Integer(-(1i64 << 31), (1i64 << 31) - 1)); // signed range = 2^32
    ops32.push(Op::Bytes(16));
    scripts.push(Script {
        name: "integer-boundaries-32bit",
        comment: "Masked 32-bit branch: ranges 2^21+1, 2^31+1 (triggers rejections), and 2^32",
        seed: b"int-32bit".to_vec(),
        ops: ops32,
    });

    // 13. 53-bit masked rejection branch (2^32 < range <= 2^53).
    let mut ops53 = Vec::new();
    for _ in 0..8 {
        ops53.push(Op::Integer(0, 1i64 << 32)); // range = 2^32 + 1 (~50% reject)
    }
    ops53.push(Op::Integer(0, (1i64 << 40) - 1)); // range = 2^40
    ops53.push(Op::Integer(-(1i64 << 52), (1i64 << 52) - 1)); // range = 2^53
    ops53.push(Op::Integer(-MAX_SAFE, -1)); // range = 2^53
    ops53.push(Op::Integer(0, MAX_SAFE - 1)); // range = 2^53
    ops53.push(Op::Integer(-1_000_000_000_000, 1_000_000_000_000)); // mixed sign, ~2^41
    ops53.push(Op::Bytes(16));
    scripts.push(Script {
        name: "integer-boundaries-53bit",
        comment: "Masked 53-bit branch: ranges 2^32+1 (triggers rejections), 2^40, 2^53, mixed sign",
        seed: b"int-53bit".to_vec(),
        ops: ops53,
    });

    // 14. Fisher-Yates shuffle: n = 0, 1, 2, 10, 52.
    scripts.push(Script {
        name: "shuffle-edge-and-deck",
        comment: "Shuffle n=0 and n=1 (draw nothing), then 2, 10, and 52",
        seed: b"shuffle-deck".to_vec(),
        ops: vec![
            Op::Shuffle(0),
            Op::Shuffle(1),
            Op::Bytes(4),
            Op::Shuffle(2),
            Op::Shuffle(10),
            Op::Shuffle(52),
            Op::Bytes(16),
        ],
    });

    // 15. Reseed mid-script (discarding unread pool) and empty entropy reseed.
    scripts.push(Script {
        name: "reseed-mid-stream-and-empty",
        comment: "Reseed mid-pool discards unread bytes; empty entropy reseeds deterministically",
        seed: b"reseed-test".to_vec(),
        ops: vec![
            Op::Bytes(100),
            Op::Reseed(vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04]),
            Op::Bytes(32),
            Op::Number,
            Op::Reseed(vec![]),
            Op::Bytes(32),
            Op::Reseed(vec![]),
            Op::Bytes(32),
        ],
    });

    // 16. Interleaved split bytes, refill, number, integer, shuffle, reseed.
    scripts.push(Script {
        name: "interleaved-split-and-refill",
        comment: "Split bytes summing to 992, bytes 0, number, integer, shuffle, bytes 33, reseed, bytes 993",
        seed: pattern(17, 0xab),
        ops: vec![
            Op::Bytes(1),
            Op::Bytes(3),
            Op::Bytes(5),
            Op::Bytes(983),
            Op::Bytes(0),
            Op::Number,
            Op::Integer(0, 1i64 << 21),
            Op::Shuffle(10),
            Op::Bytes(33),
            Op::Reseed(vec![0xca, 0xfe]),
            Op::Bytes(993),
            Op::Bytes(0),
        ],
    });

    // 17. Rejections occurring across pool refill boundaries.
    scripts.push(Script {
        name: "rejection-across-pool-boundary",
        comment: "Draws with rejection straddling pool refill boundary (4 bytes left before word4 and word8)",
        seed: b"boundary-reject".to_vec(),
        ops: vec![
            Op::Bytes(988),
            Op::Integer(0, 1i64 << 21),
            Op::Integer(0, 1i64 << 21),
            Op::Integer(0, 1i64 << 21),
            Op::Bytes(988),
            Op::Integer(0, 1i64 << 32),
            Op::Integer(0, 1i64 << 32),
            Op::Bytes(16),
        ],
    });

    // 18. Multiple consecutive numbers and integers straddling 992-byte pool boundary.
    scripts.push(Script {
        name: "straddle-numbers-and-integers",
        comment: "Draws straddling pool boundary without prior discard (992 is divisible by 8)",
        seed: b"straddle-clean".to_vec(),
        ops: vec![
            Op::Bytes(984),
            Op::Number,
            Op::Number,
            Op::Bytes(976),
            Op::Integer(0, 1i64 << 31),
            Op::Integer(0, 1i64 << 31),
            Op::Integer(0, 1i64 << 32),
            Op::Bytes(8),
        ],
    });

    scripts
}

fn main() {
    self_check_primitives();

    let scripts = build_scripts();
    let mut total = RejectCounts::default();

    struct ScriptOut {
        name: &'static str,
        comment: &'static str,
        seed_hex: String,
        rejects: RejectCounts,
        ops_json: Vec<String>,
    }

    let mut rendered = Vec::with_capacity(scripts.len());

    for s in &scripts {
        let mut g = Csprng::from_seed(&s.seed);
        let mut ops_json = Vec::with_capacity(s.ops.len());
        for op in &s.ops {
            match op {
                Op::Bytes(n) => {
                    let out = g.take(*n);
                    ops_json.push(format!(
                        "{{ \"op\": \"bytes\", \"n\": {}, \"expected\": \"{}\" }}",
                        n,
                        hex(&out)
                    ));
                }
                Op::Number => {
                    let bits = g.next_number_bits();
                    ops_json.push(format!(
                        "{{ \"op\": \"number\", \"expected\": \"{}\" }}",
                        bits
                    ));
                }
                Op::Integer(min, max) => {
                    let val = g.next_integer(*min, *max);
                    ops_json.push(format!(
                        "{{ \"op\": \"integer\", \"min\": {}, \"max\": {}, \"expected\": \"{}\" }}",
                        min, max, val
                    ));
                }
                Op::Shuffle(n) => {
                    let perm = g.shuffle(*n);
                    let list = perm
                        .iter()
                        .map(|v| v.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    ops_json.push(format!(
                        "{{ \"op\": \"shuffle\", \"n\": {}, \"expected\": [{}] }}",
                        n, list
                    ));
                }
                Op::Reseed(ent) => {
                    g.reseed(&[ent.as_slice()]);
                    ops_json.push(format!(
                        "{{ \"op\": \"reseed\", \"entropy\": \"{}\" }}",
                        hex(ent)
                    ));
                }
            }
        }
        total.lemire += g.rejects.lemire;
        total.mask32 += g.rejects.mask32;
        total.mask53 += g.rejects.mask53;
        rendered.push(ScriptOut {
            name: s.name,
            comment: s.comment,
            seed_hex: hex(&s.seed),
            rejects: g.rejects,
            ops_json,
        });
    }

    assert!(
        total.lemire > 0,
        "expected at least one Lemire branch rejection"
    );
    assert!(
        total.mask32 > 0,
        "expected at least one 32-bit masked branch rejection"
    );
    assert!(
        total.mask53 > 0,
        "expected at least one 53-bit masked branch rejection"
    );

    println!("{{");
    println!("  \"spec\": \"munire csprng v1\",");
    println!("  \"source\": \"Rust chacha20 =0.10.2, blake3 =1.8.9\",");
    println!("  \"pool_bytes\": {},", POOL);
    println!(
        "  \"comment\": \"Rejections triggered across scripts: lemire={}, mask32={}, mask53={}\",",
        total.lemire, total.mask32, total.mask53
    );
    println!("  \"rejection_counts\": {{");
    println!("    \"lemire\": {},", total.lemire);
    println!("    \"mask32\": {},", total.mask32);
    println!("    \"mask53\": {}", total.mask53);
    println!("  }},");
    println!("  \"scripts\": [");
    for (si, s) in rendered.iter().enumerate() {
        let scomma = if si + 1 == rendered.len() { "" } else { "," };
        println!("    {{");
        println!("      \"name\": \"{}\",", json_escape(s.name));
        println!("      \"comment\": \"{}\",", json_escape(s.comment));
        println!("      \"seed\": \"{}\",", s.seed_hex);
        println!(
            "      \"rejections\": {{ \"lemire\": {}, \"mask32\": {}, \"mask53\": {} }},",
            s.rejects.lemire, s.rejects.mask32, s.rejects.mask53
        );
        println!("      \"ops\": [");
        for (oi, op_line) in s.ops_json.iter().enumerate() {
            let ocomma = if oi + 1 == s.ops_json.len() { "" } else { "," };
            println!("        {}{}", op_line, ocomma);
        }
        println!("      ]");
        println!("    }}{}", scomma);
    }
    println!("  ]");
    println!("}}");
}
