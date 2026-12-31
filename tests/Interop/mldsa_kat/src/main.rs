//! Generates final FIPS 204 reference fixtures using RustCrypto ML-DSA.

use std::fmt::Write;

use ml_dsa::{
    MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed, Signature, SigningKey, VerifyingKey, B32,
};
use shake::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

const CASE_LENGTHS: [(usize, usize); 6] =
    [(0, 0), (1, 1), (33, 255), (1025, 0), (64, 17), (137, 255)];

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
    let comma = if index + 1 == CASE_LENGTHS.len() {
        ""
    } else {
        ","
    };
    println!("    }}{comma}");
}

fn print_set<P: MlDsaParams>(set: &str, comma: &str) {
    println!("  \"{set}\": [");
    for (index, (message_len, context_len)) in CASE_LENGTHS.into_iter().enumerate() {
        let label = format!("munire ml-dsa kat v1/{set}/{index}");
        let mut hash = Shake256::default();
        hash.update(label.as_bytes());
        let mut input = hash.finalize_xof();
        let mut seed = Seed::default();
        let mut rnd = B32::default();
        let mut message = vec![0; message_len];
        let mut context = vec![0; context_len];
        input.read(&mut seed);
        input.read(&mut rnd);
        input.read(&mut message);
        input.read(&mut context);
        let zero_rnd = B32::default();
        if index == 0 {
            seed.fill(0);
            rnd = zero_rnd.clone();
        } else if index == 1 {
            seed.fill(0xff);
        }

        let key = SigningKey::<P>::from_seed(&seed);
        let expanded = key.expanded_key();
        // This fixture exports the FIPS 204 skEncode representation.
        #[allow(deprecated)]
        let sk = expanded.to_expanded();
        let pk = expanded.verifying_key().encode();
        let verifier = VerifyingKey::<P>::decode(&pk);
        let prefix = [0, u8::try_from(context_len).unwrap()];
        let formatted = [prefix.as_slice(), context.as_slice(), message.as_slice()];
        let signature = expanded.sign_internal(&formatted, &rnd).encode();
        let signature_det = expanded.sign_internal(&formatted, &zero_rnd).encode();
        assert_eq!(
            expanded
                .sign_deterministic(&message, &context)
                .unwrap()
                .encode(),
            signature_det,
            "{label}: deterministic signing API mismatch",
        );

        let verifies = |bytes: &[u8], ctx: &[u8]| {
            Signature::<P>::try_from(bytes)
                .is_ok_and(|sig| verifier.verify_with_context(&message, ctx, &sig))
        };
        assert!(
            verifies(&signature, &context),
            "{label}: signature rejected"
        );
        assert!(
            verifies(&signature_det, &context),
            "{label}: deterministic signature rejected",
        );

        let mut bad_signature = signature.clone();
        // Byte 0 is in the challenge, byte 96 is in z, and the last byte is in the hint.
        let offset = [0, 96, signature.len() - 1, 17, 257, signature.len() - 2][index];
        bad_signature[offset] ^= 1 << index;
        assert!(
            !verifies(&bad_signature, &context),
            "{label}: accepted bit flip"
        );

        let mut wrong_context = context.clone();
        if let Some(first) = wrong_context.first_mut() {
            *first ^= 1;
        } else {
            wrong_context.push(0);
        }
        assert!(
            !verifies(&signature, &wrong_context),
            "{label}: accepted wrong context"
        );
        assert!(
            !verifies(&signature_det, &wrong_context),
            "{label}: accepted wrong context for deterministic signature",
        );

        print_case(
            &[
                ("seed", &seed),
                ("pk", &pk),
                ("sk", &sk),
                ("message", &message),
                ("context", &context),
                ("rnd", &rnd),
                ("signature", &signature),
                ("signature_det", &signature_det),
                ("bad_signature", &bad_signature),
                ("wrong_context", &wrong_context),
            ],
            index,
        );
    }
    println!("  ]{comma}");
    eprintln!(
        "ML-DSA-{set}: {} cases passed signing and verification checks",
        CASE_LENGTHS.len()
    );
}

fn main() {
    println!("{{");
    print_set::<MlDsa44>("44", ",");
    print_set::<MlDsa65>("65", ",");
    print_set::<MlDsa87>("87", "");
    println!("}}");
}
