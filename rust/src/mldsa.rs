//! ML-DSA-65 (FIPS 204), the post-quantum half of hybrid envelopes
//! (ADRs 0050, 0051), signed in Rust (ADR 0058).
//!
//! The implementation is libcrux-ml-dsa, pinned exactly because it is
//! pre-1.0. It picks its code at run time: AVX2 on x86_64 processors that
//! have it, NEON on aarch64, portable code otherwise; `backend()` says
//! which. A key comes from the 32-byte FIPS 204 seed xi, so a seed gives
//! the same key here as OpenSSL's `MLDSA65PrivateKey.from_seed_bytes`, and
//! signatures from either verify under the other. Both are proven against
//! pyca/cryptography by tests/test_rust_mldsa_parity.py; tests/mldsa.rs
//! pins the key a fixed seed must give.
//!
//! Signing is hedged (FIPS 204 section 3.4): 32 fresh bytes from the
//! operating system per signature. Every signature is verified against the
//! signer's own key before it is returned, so a fault during signing gives
//! an error, never a bad signature.
//!
//! Key hygiene is best effort, as for the Ed25519 signer: the decoded seed
//! sits in a Zeroizing buffer and the expanded signing key is wiped on
//! drop. Copies libcrux makes on its own stack while deriving or signing
//! are not ours to wipe.
//!
//! Errors are values: lib.rs bans panics on this path.

use libcrux_ml_dsa::ml_dsa_65::{
    self, MLDSA65Signature, MLDSA65SigningKey, MLDSA65VerificationKey,
};
use libcrux_ml_dsa::{
    KEY_GENERATION_RANDOMNESS_SIZE, MLDSASignature, MLDSAVerificationKey, SIGNING_RANDOMNESS_SIZE,
};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Raw ML-DSA-65 public key.
pub const PUBLIC_KEY_BYTES: usize = 1952;
/// ML-DSA-65 signature.
pub const SIGNATURE_BYTES: usize = 3309;
/// FIPS 204 caps the context string at 255 bytes.
pub const MAX_CONTEXT_BYTES: usize = 255;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MlDsaError {
    #[error("an ML-DSA seed is 32 bytes (64 hex characters)")]
    BadSeed,
    #[error("an ML-DSA context is at most 255 bytes")]
    ContextTooLong,
    #[error("the operating system gave no randomness for hedged signing")]
    NoRandomness,
    #[error("ML-DSA-65 signing failed")]
    SigningFailed,
    #[error("ML-DSA signature did not verify against its own key; refusing it")]
    SelfCheckFailed,
}

/// An ML-DSA-65 key pair derived from a FIPS 204 seed.
pub struct MlDsa65Key {
    signing_key: MLDSA65SigningKey,
    verification_key: MLDSA65VerificationKey,
    key_id: String,
}

impl MlDsa65Key {
    /// The key pair for the 32-byte seed xi (FIPS 204 ML-DSA.KeyGen_internal).
    pub fn from_seed(seed: &[u8]) -> Result<Self, MlDsaError> {
        let mut xi = Zeroizing::new([0u8; KEY_GENERATION_RANDOMNESS_SIZE]);
        if seed.len() != xi.len() {
            return Err(MlDsaError::BadSeed);
        }
        xi.copy_from_slice(seed);
        let pair = ml_dsa_65::generate_key_pair(*xi);
        let key_id = hex::encode(Sha256::digest(pair.verification_key.as_slice()));
        Ok(Self {
            signing_key: pair.signing_key,
            verification_key: pair.verification_key,
            key_id,
        })
    }

    /// The key pair for a 64-hex seed.
    pub fn from_seed_hex(seed_hex: &str) -> Result<Self, MlDsaError> {
        let seed = Zeroizing::new(hex::decode(seed_hex.trim()).map_err(|_| MlDsaError::BadSeed)?);
        Self::from_seed(&seed)
    }

    /// The raw public key (1,952 bytes).
    pub fn public_key(&self) -> &[u8] {
        self.verification_key.as_slice()
    }

    /// sha256 of the raw public key, hex: the value verifiers pin.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// A hedged ML-DSA-65 signature over `message` under `context`, checked
    /// against this key before it is returned.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<MLDSA65Signature, MlDsaError> {
        if context.len() > MAX_CONTEXT_BYTES {
            return Err(MlDsaError::ContextTooLong);
        }
        let mut randomness = Zeroizing::new([0u8; SIGNING_RANDOMNESS_SIZE]);
        OsRng
            .try_fill_bytes(&mut *randomness)
            .map_err(|_| MlDsaError::NoRandomness)?;
        let signature = ml_dsa_65::sign(&self.signing_key, message, context, *randomness)
            .map_err(|_| MlDsaError::SigningFailed)?;
        ml_dsa_65::verify(&self.verification_key, message, context, &signature)
            .map_err(|_| MlDsaError::SelfCheckFailed)?;
        Ok(signature)
    }
}

impl Drop for MlDsa65Key {
    fn drop(&mut self) {
        self.signing_key.as_ref_mut().zeroize();
    }
}

/// True only when `signature` is a valid ML-DSA-65 signature by
/// `public_key` over `message` under `context`. Wrong lengths, an
/// over-long context and every malformed input answer false.
pub fn verify(public_key: &[u8], signature: &[u8], message: &[u8], context: &[u8]) -> bool {
    let Ok(public_key) = <[u8; PUBLIC_KEY_BYTES]>::try_from(public_key) else {
        return false;
    };
    let Ok(signature) = <[u8; SIGNATURE_BYTES]>::try_from(signature) else {
        return false;
    };
    if context.len() > MAX_CONTEXT_BYTES {
        return false;
    }
    ml_dsa_65::verify(
        &MLDSAVerificationKey::new(public_key),
        message,
        context,
        &MLDSASignature::new(signature),
    )
    .is_ok()
}

/// The code libcrux runs on this processor: "avx2", "neon" or "portable".
/// It asks the same CPU check libcrux's own dispatch asks.
pub fn backend() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        if libcrux_platform::simd256_support() {
            return "avx2";
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if libcrux_platform::simd128_support() {
            return "neon";
        }
    }
    "portable"
}

/// `pv_runtime.RustMlDsa65Signer(seed_hex)`: the Python face of MlDsa65Key.
#[pyclass(frozen)]
pub struct RustMlDsa65Signer {
    key: MlDsa65Key,
}

#[pymethods]
impl RustMlDsa65Signer {
    #[new]
    fn new(seed_hex: &str) -> PyResult<Self> {
        MlDsa65Key::from_seed_hex(seed_hex)
            .map(|key| Self { key })
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// Sign with the GIL released: signing is pure Rust compute and must not
    /// stall the Python process.
    fn sign<'py>(
        &self,
        py: Python<'py>,
        message: &[u8],
        context: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let signature = py
            .detach(|| self.key.sign(message, context))
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, signature.as_slice()))
    }

    #[getter]
    fn public_key<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.key.public_key())
    }

    #[getter]
    fn key_id(&self) -> String {
        self.key.key_id().to_string()
    }
}

#[pyfunction]
fn mldsa65_verify(
    py: Python<'_>,
    public_key: &[u8],
    signature: &[u8],
    message: &[u8],
    context: &[u8],
) -> bool {
    py.detach(|| verify(public_key, signature, message, context))
}

#[pyfunction]
fn mldsa_backend() -> &'static str {
    backend()
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<RustMlDsa65Signer>()?;
    m.add_function(wrap_pyfunction!(mldsa65_verify, m)?)?;
    m.add_function(wrap_pyfunction!(mldsa_backend, m)?)?;
    Ok(())
}
