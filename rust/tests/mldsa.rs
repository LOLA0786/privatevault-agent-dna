//! ML-DSA-65 signer (src/mldsa.rs, ADR 0058).
//!
//! The key ids below are what OpenSSL (through pyca/cryptography's
//! MLDSA65PrivateKey.from_seed_bytes) derives from the same seeds: a key
//! made here is the key the Python signer and every verifier already know.
//! tests/test_rust_mldsa_parity.py checks signatures across the two.

use pv_runtime::mldsa::{self, MAX_CONTEXT_BYTES, MlDsa65Key, MlDsaError, SIGNATURE_BYTES};

const SEED_SEVENS: [u8; 32] = [7u8; 32];
const SEVENS_KEY_ID: &str = "d3a1e51ecf491b79ca7691bd269271f8d8e8d94313a6abcc6c8ae8bc34b5f9aa";
const COUNTING_KEY_ID: &str = "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9";

const MESSAGE: &[u8] = b"pv-hybrid-envelope/2\x00 a bound message";

fn counting_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    for (i, byte) in seed.iter_mut().enumerate() {
        *byte = i as u8;
    }
    seed
}

#[test]
fn a_fixed_seed_gives_the_key_openssl_derives() {
    let key = MlDsa65Key::from_seed(&SEED_SEVENS).unwrap();
    assert_eq!(key.key_id(), SEVENS_KEY_ID);
    assert_eq!(key.public_key().len(), mldsa::PUBLIC_KEY_BYTES);

    let key = MlDsa65Key::from_seed(&counting_seed()).unwrap();
    assert_eq!(key.key_id(), COUNTING_KEY_ID);

    let from_hex = MlDsa65Key::from_seed_hex(&hex::encode(counting_seed())).unwrap();
    assert_eq!(from_hex.public_key(), key.public_key());
}

#[test]
fn a_signature_verifies_only_for_its_message_context_and_key() {
    let key = MlDsa65Key::from_seed(&SEED_SEVENS).unwrap();
    let other = MlDsa65Key::from_seed(&counting_seed()).unwrap();
    for context in [&b""[..], &b"pv-hybrid-envelope/1"[..]] {
        let signature = key.sign(MESSAGE, context).unwrap();
        let signature = signature.as_slice();
        assert_eq!(signature.len(), SIGNATURE_BYTES);
        assert!(mldsa::verify(key.public_key(), signature, MESSAGE, context));
        assert!(!mldsa::verify(
            key.public_key(),
            signature,
            b"another message",
            context
        ));
        assert!(!mldsa::verify(
            key.public_key(),
            signature,
            MESSAGE,
            b"another context"
        ));
        assert!(!mldsa::verify(
            other.public_key(),
            signature,
            MESSAGE,
            context
        ));
    }
}

#[test]
fn signing_is_hedged() {
    let key = MlDsa65Key::from_seed(&SEED_SEVENS).unwrap();
    let first = key.sign(MESSAGE, b"").unwrap();
    let second = key.sign(MESSAGE, b"").unwrap();
    assert_ne!(
        first.as_slice(),
        second.as_slice(),
        "fresh randomness per signature"
    );
    assert!(mldsa::verify(
        key.public_key(),
        first.as_slice(),
        MESSAGE,
        b""
    ));
    assert!(mldsa::verify(
        key.public_key(),
        second.as_slice(),
        MESSAGE,
        b""
    ));
}

#[test]
fn a_changed_signature_byte_fails() {
    let key = MlDsa65Key::from_seed(&SEED_SEVENS).unwrap();
    let mut signature = key.sign(MESSAGE, b"").unwrap().as_slice().to_vec();
    for index in [0, SIGNATURE_BYTES / 2, SIGNATURE_BYTES - 1] {
        signature[index] ^= 0x01;
        assert!(!mldsa::verify(key.public_key(), &signature, MESSAGE, b""));
        signature[index] ^= 0x01;
    }
    assert!(mldsa::verify(key.public_key(), &signature, MESSAGE, b""));
}

#[test]
fn malformed_inputs_answer_false_or_an_error() {
    let key = MlDsa65Key::from_seed(&SEED_SEVENS).unwrap();
    let signature = key.sign(MESSAGE, b"").unwrap();
    let signature = signature.as_slice();
    let public_key = key.public_key();

    assert!(!mldsa::verify(&public_key[1..], signature, MESSAGE, b""));
    assert!(!mldsa::verify(public_key, &signature[1..], MESSAGE, b""));
    assert!(!mldsa::verify(&[], &[], MESSAGE, b""));

    let long_context = vec![b'c'; MAX_CONTEXT_BYTES + 1];
    assert!(!mldsa::verify(
        public_key,
        signature,
        MESSAGE,
        &long_context
    ));
    assert_eq!(
        key.sign(MESSAGE, &long_context).err(),
        Some(MlDsaError::ContextTooLong)
    );
    let longest = vec![b'c'; MAX_CONTEXT_BYTES];
    let signed = key.sign(MESSAGE, &longest).unwrap();
    assert!(mldsa::verify(
        public_key,
        signed.as_slice(),
        MESSAGE,
        &longest
    ));
}

#[test]
fn bad_seeds_are_refused() {
    assert_eq!(
        MlDsa65Key::from_seed(&[7u8; 31]).err(),
        Some(MlDsaError::BadSeed)
    );
    assert_eq!(
        MlDsa65Key::from_seed(&[7u8; 33]).err(),
        Some(MlDsaError::BadSeed)
    );
    assert_eq!(
        MlDsa65Key::from_seed_hex("zz").err(),
        Some(MlDsaError::BadSeed)
    );
    assert_eq!(
        MlDsa65Key::from_seed_hex(&"07".repeat(33)).err(),
        Some(MlDsaError::BadSeed)
    );
}

#[test]
fn the_backend_is_the_code_that_runs() {
    let backend = mldsa::backend();
    assert!(["avx2", "neon", "portable"].contains(&backend), "{backend}");
    #[cfg(target_arch = "x86_64")]
    assert_eq!(backend == "avx2", std::is_x86_feature_detected!("avx2"));
    #[cfg(target_arch = "aarch64")]
    assert_eq!(backend, "neon");
}
