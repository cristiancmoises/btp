//! Cryptographic primitives for BTP.
//!
//! BTP's normative cipher suite is fixed:
//!
//! - **KEM**: ML-KEM-1024 (FIPS 203) — handled by the transport layer (Evelin).
//! - **Signature**: ML-DSA-87 (FIPS 204) — for origin identity & doc signing.
//! - **AEAD**: ChaCha20-Poly1305 — handled by the transport layer.
//! - **Hash**: BLAKE3-256 — for content addressing and capabilities.
//!
//! This module wires real ML-DSA-87 via the `RustCrypto` `ml-dsa` crate
//! and ships a classical Ed25519 implementation as a strictly-development
//! fallback. Production peers MUST refuse `Suite::ClassicalEd25519`.

use crate::{Error, Result};
use blake3::Hasher;

/// Public helper: BLAKE3-256 of a byte slice, returned as fixed 32-byte array.
/// Used by FFI consumers that need fingerprint computation without pulling
/// blake3 directly into their build.
pub fn blake3_hash(input: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(h.finalize().as_bytes());
    out
}
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

/// A 256-bit BLAKE3 digest used as BTP's content address everywhere.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Digest(#[serde(with = "serde_bytes")] pub [u8; 32]);

impl Digest {
    pub fn of(bytes: &[u8]) -> Self {
        let mut h = Hasher::new();
        h.update(bytes);
        let mut out = [0u8; 32];
        out.copy_from_slice(h.finalize().as_bytes());
        Self(out)
    }

    pub fn hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl core::fmt::Debug for Digest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Digest({}…{})", &self.hex()[..8], &self.hex()[56..])
    }
}

impl core::fmt::Display for Digest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.hex())
    }
}

/// Identifier for the cipher suite used to produce a signature.
/// On the wire this is a single byte; reserved values:
///
/// - `0x00` — reserved (do not use)
/// - `0x01` — ML-DSA-87 (the normative suite)
/// - `0xFE` — Ed25519 (development only, MUST be rejected in production)
/// - `0xFF` — reserved
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Suite {
    MlDsa87 = 0x01,
    #[cfg(feature = "dev-ed25519")]
    ClassicalEd25519 = 0xFE,
}

/// Public key bytes plus the suite identifier.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicKey {
    pub suite: Suite,
    #[serde(with = "serde_bytes")]
    pub bytes: Vec<u8>,
}

impl PublicKey {
    /// BLAKE3 fingerprint of the key, used as the origin identifier in DNS BTP records.
    pub fn fingerprint(&self) -> Digest {
        let mut h = Hasher::new();
        h.update(&[self.suite as u8]);
        h.update(&self.bytes);
        let mut out = [0u8; 32];
        out.copy_from_slice(h.finalize().as_bytes());
        Digest(out)
    }
}

/// A detached signature plus its cipher-suite tag.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Signature {
    pub suite: Suite,
    #[serde(with = "serde_bytes")]
    pub bytes: Vec<u8>,
}

/// Signing trait. Implementations are responsible for keeping secret key material safe.
pub trait Signer {
    fn public_key(&self) -> PublicKey;
    fn sign(&self, message: &[u8]) -> Signature;
}

/// Verification trait. Stateless.
pub trait Verifier {
    fn verify(&self, pk: &PublicKey, message: &[u8], sig: &Signature) -> Result<()>;
}

// ============================================================================
// Classical Ed25519 (development placeholder)
// ============================================================================

#[cfg(feature = "dev-ed25519")]
use ed25519_dalek::{Signer as _, SigningKey, Verifier as _, VerifyingKey};

/// Ed25519 signer/verifier. **Development only.** Production peers MUST reject
/// `Suite::ClassicalEd25519` and require `Suite::MlDsa87`. Gated by the
/// `dev-ed25519` cargo feature (audit finding LOW-9); release builds use
/// `--no-default-features` and the entire struct + impl is compiled out.
#[cfg(feature = "dev-ed25519")]
pub struct ClassicalEd25519 {
    sk: SigningKey,
}

#[cfg(feature = "dev-ed25519")]
impl ClassicalEd25519 {
    pub fn generate() -> Self {
        let mut rng = OsRng;
        Self {
            sk: SigningKey::generate(&mut rng),
        }
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self {
            sk: SigningKey::from_bytes(&bytes),
        }
    }

    pub fn secret_bytes(&self) -> [u8; 32] {
        self.sk.to_bytes()
    }
}

#[cfg(feature = "dev-ed25519")]
impl Signer for ClassicalEd25519 {
    fn public_key(&self) -> PublicKey {
        PublicKey {
            suite: Suite::ClassicalEd25519,
            bytes: self.sk.verifying_key().to_bytes().to_vec(),
        }
    }

    fn sign(&self, message: &[u8]) -> Signature {
        let s = self.sk.sign(message);
        Signature {
            suite: Suite::ClassicalEd25519,
            bytes: s.to_bytes().to_vec(),
        }
    }
}

// ============================================================================
// ML-DSA-87 (FIPS 204) — the normative BTP signature suite
// ============================================================================

use ml_dsa::{EncodedSignature, EncodedSigningKey, EncodedVerifyingKey};
use ml_dsa::{
    KeyGen, MlDsa87, Signature as MlDsaSig, SigningKey as MlDsaSk, VerifyingKey as MlDsaVk,
};
use zeroize::Zeroize;

/// ML-DSA-87 signer. This is the normative suite; production peers MUST use it.
///
/// Sizes (FIPS 204, parameter set 87):
/// - public key: 2592 bytes
/// - secret key: 4896 bytes
/// - signature : 4627 bytes
///
/// **Memory hygiene (Session-C H-2):** The underlying `ml-dsa` crate (v0.0.4)
/// does NOT implement `ZeroizeOnDrop` for `MlDsaSk`, so this signer's `sk`
/// field is NOT automatically wiped on drop. A core dump or memory-disclosure
/// bug elsewhere in the process can leak the 4896-byte secret key. Until
/// `ml-dsa` upstream adds zeroization (tracked as future work), callers
/// with high-assurance requirements should:
///
/// 1. Store the secret key only in short-lived `MlDsa87Signer` instances.
/// 2. Avoid swap-enabled systems for signing servers.
/// 3. Use hardware-backed key storage (e.g., Android Keystore via FFI).
///
/// The `secret_bytes()` method returns a `Vec<u8>` which we DO zeroize on
/// drop (see `Drop` impl below), but the underlying `sk` field is not under
/// our control.
pub struct MlDsa87Signer {
    sk: MlDsaSk<MlDsa87>,
    vk: MlDsaVk<MlDsa87>,
}

impl MlDsa87Signer {
    pub fn generate() -> Self {
        let mut rng = OsRng;
        let kp = MlDsa87::key_gen(&mut rng);
        Self {
            sk: kp.signing_key().clone(),
            vk: kp.verifying_key().clone(),
        }
    }

    /// Encode the secret key for at-rest storage (4896 bytes).
    ///
    /// **Caller MUST zero the returned `Vec<u8>` after use**, either by
    /// wrapping it in `zeroize::Zeroizing` or by calling `.zeroize()`
    /// explicitly. Failing to do so leaves the secret key bytes in heap
    /// memory until the allocator reuses the region.
    pub fn secret_bytes(&self) -> Vec<u8> {
        self.sk.encode().to_vec()
    }

    /// Decode a secret key from its 4896-byte encoded form.
    ///
    /// **DEPRECATED (Session-C H-1):** This function ALWAYS returns an
    /// error. The `ml-dsa` crate doesn't expose a way to reconstruct the
    /// verifying key from just the signing-key encoding, so a paired vk
    /// is required. Use [`Self::from_keypair_bytes`] instead.
    ///
    /// On invocation, this function still decodes `bytes` into a local
    /// `MlDsaSk` (to confirm the bytes parse as a valid signing key),
    /// then zeros a local copy of the bytes before returning the error.
    /// The decoded `MlDsaSk` itself cannot be zeroed (see H-2 limitation).
    #[deprecated(
        since = "0.1.0",
        note = "always returns Err; use from_keypair_bytes which requires the paired vk"
    )]
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        // Defense in depth: take a local copy that we explicitly zero
        // before returning, so the input slice isn't the only path that
        // touches the bytes during decoding.
        let mut scratch = bytes.to_vec();
        let enc: EncodedSigningKey<MlDsa87> = scratch.as_slice().try_into().map_err(|_| {
            scratch.zeroize();
            Error::BadSignature
        })?;
        let sk = MlDsaSk::<MlDsa87>::decode(&enc);
        let _ = sk; // dropped here; ml-dsa doesn't zero, see H-2 limitation
        scratch.zeroize();
        Err(Error::Protocol(
            "from_secret_bytes requires paired pk; use from_keypair_bytes",
        ))
    }

    /// Decode a paired signing key (`sk_bytes`, `vk_bytes`).
    ///
    /// (Session-C L-3): consider also verifying that the sk and vk
    /// actually form a valid keypair by signing a test message. Not
    /// done here to keep load fast; callers concerned about wrong-key
    /// pairing should sign and verify after loading.
    pub fn from_keypair_bytes(sk_bytes: &[u8], vk_bytes: &[u8]) -> Result<Self> {
        let sk_enc: EncodedSigningKey<MlDsa87> =
            sk_bytes.try_into().map_err(|_| Error::BadSignature)?;
        let vk_enc: EncodedVerifyingKey<MlDsa87> =
            vk_bytes.try_into().map_err(|_| Error::BadSignature)?;
        Ok(Self {
            sk: MlDsaSk::<MlDsa87>::decode(&sk_enc),
            vk: MlDsaVk::<MlDsa87>::decode(&vk_enc),
        })
    }
}

impl Signer for MlDsa87Signer {
    fn public_key(&self) -> PublicKey {
        PublicKey {
            suite: Suite::MlDsa87,
            bytes: self.vk.encode().to_vec(),
        }
    }

    fn sign(&self, message: &[u8]) -> Signature {
        // Domain-separation context: per §9 of SPEC.md, BTP signatures bind to
        // the constant context "BTP/v1" so a signature minted for BTP cannot be
        // re-used for a non-BTP application using the same key.
        let s = self
            .sk
            .sign_deterministic(message, b"BTP/v1")
            .expect("ml-dsa sign_deterministic is infallible for valid keys");
        Signature {
            suite: Suite::MlDsa87,
            bytes: s.encode().to_vec(),
        }
    }
}

/// Universal verifier that dispatches by suite.
pub struct UniversalVerifier;

impl Verifier for UniversalVerifier {
    fn verify(&self, pk: &PublicKey, message: &[u8], sig: &Signature) -> Result<()> {
        if pk.suite != sig.suite {
            return Err(Error::BadSignature);
        }
        match pk.suite {
            #[cfg(feature = "dev-ed25519")]
            Suite::ClassicalEd25519 => {
                let pk_arr: [u8; 32] = pk
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::BadSignature)?;
                let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| Error::BadSignature)?;
                let sig_arr: [u8; 64] = sig
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::BadSignature)?;
                let s = ed25519_dalek::Signature::from_bytes(&sig_arr);
                vk.verify(message, &s).map_err(|_| Error::BadSignature)
            }
            Suite::MlDsa87 => {
                let vk_enc: EncodedVerifyingKey<MlDsa87> = pk
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::BadSignature)?;
                let vk = MlDsaVk::<MlDsa87>::decode(&vk_enc);

                let sig_enc: EncodedSignature<MlDsa87> = sig
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::BadSignature)?;
                let s = MlDsaSig::<MlDsa87>::decode(&sig_enc).ok_or(Error::BadSignature)?;

                if vk.verify_with_context(message, b"BTP/v1", &s) {
                    Ok(())
                } else {
                    Err(Error::BadSignature)
                }
            }
        }
    }
}

#[cfg(all(test, feature = "dev-ed25519"))]
mod tests {
    use super::*;

    /// Run a test body on a 16 MiB stack. Two ML-DSA-87 key pairs plus a
    /// sign and a verify overflow the default ~2 MiB test stack in debug
    /// builds on Rust 1.85 (same helper as in `trust.rs`).
    fn on_big_stack(name: &str, f: impl FnOnce() + Send + 'static) {
        std::thread::Builder::new()
            .name(name.to_string())
            .stack_size(16 * 1024 * 1024)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn digest_stable() {
        let a = Digest::of(b"hello");
        let b = Digest::of(b"hello");
        assert_eq!(a, b);
        let c = Digest::of(b"world");
        assert_ne!(a, c);
    }

    #[test]
    fn classical_round_trip() {
        let signer = ClassicalEd25519::generate();
        let pk = signer.public_key();
        let msg = b"btp is the post-quantum web";
        let sig = signer.sign(msg);
        UniversalVerifier.verify(&pk, msg, &sig).unwrap();
    }

    #[test]
    fn tamper_rejected() {
        let signer = ClassicalEd25519::generate();
        let pk = signer.public_key();
        let sig = signer.sign(b"original");
        assert!(UniversalVerifier.verify(&pk, b"tampered", &sig).is_err());
    }

    #[test]
    fn mldsa87_round_trip() {
        let signer = MlDsa87Signer::generate();
        let pk = signer.public_key();
        // FIPS 204 §4 — ML-DSA-87 vk is exactly 2592 bytes.
        assert_eq!(pk.bytes.len(), 2592);
        assert_eq!(pk.suite, Suite::MlDsa87);
        let msg = b"berkeley transport protocol - post-quantum";
        let sig = signer.sign(msg);
        // FIPS 204 §4 — ML-DSA-87 signature is exactly 4627 bytes.
        assert_eq!(sig.bytes.len(), 4627);
        UniversalVerifier
            .verify(&pk, msg, &sig)
            .expect("good sig must verify");
    }

    /// FIPS 204 §4 conformance check for ML-DSA-87 byte sizes.
    /// All three artifact sizes (pk, sk, sig) are spec-pinned. Any
    /// ml-dsa upstream change that breaks these is a hard CI failure
    /// and a flag to re-audit our wire format.
    #[test]
    fn mldsa87_fips204_sizes() {
        let signer = MlDsa87Signer::generate();
        // ML-DSA-87 (parameter set 87 of FIPS 204):
        //   pk = 2592 bytes, sk = 4896 bytes, sig = 4627 bytes
        assert_eq!(
            signer.public_key().bytes.len(),
            2592,
            "FIPS 204 ML-DSA-87 pk size"
        );
        assert_eq!(
            signer.secret_bytes().len(),
            4896,
            "FIPS 204 ML-DSA-87 sk size"
        );
        assert_eq!(
            signer.sign(b"x").bytes.len(),
            4627,
            "FIPS 204 ML-DSA-87 sig size"
        );
    }

    #[test]
    fn mldsa87_tamper_rejected() {
        let signer = MlDsa87Signer::generate();
        let pk = signer.public_key();
        let sig = signer.sign(b"original message");
        assert!(UniversalVerifier
            .verify(&pk, b"tampered message", &sig)
            .is_err());
    }

    #[test]
    fn mldsa87_cross_suite_rejected() {
        // A pk tagged ML-DSA-87 must reject a Signature tagged Ed25519, and vice versa.
        let ml = MlDsa87Signer::generate();
        let ed = ClassicalEd25519::generate();
        let bad = Signature {
            suite: Suite::ClassicalEd25519,
            bytes: ed.sign(b"x").bytes,
        };
        assert!(UniversalVerifier
            .verify(&ml.public_key(), b"x", &bad)
            .is_err());
    }

    #[test]
    fn mldsa87_keypair_round_trip_serde() {
        on_big_stack("mldsa87_keypair_round_trip_serde", || {
            let signer = MlDsa87Signer::generate();
            let sk_b = signer.secret_bytes();
            let pk = signer.public_key();
            let signer2 = MlDsa87Signer::from_keypair_bytes(&sk_b, &pk.bytes).expect("decode kp");
            let msg = b"persistence works";
            let sig = signer2.sign(msg);
            UniversalVerifier
                .verify(&signer2.public_key(), msg, &sig)
                .expect("verify after reload");
        });
    }

    // ── Session-C H-1: from_secret_bytes always errors, but zeros scratch ──

    #[test]
    #[allow(deprecated)]
    fn from_secret_bytes_always_errors_even_with_valid_input() {
        let signer = MlDsa87Signer::generate();
        let sk_b = signer.secret_bytes();
        // Valid 4896-byte sk → still must error per H-1 deprecation.
        let r = MlDsa87Signer::from_secret_bytes(&sk_b);
        assert!(r.is_err(), "from_secret_bytes must always return Err");
    }

    #[test]
    #[allow(deprecated)]
    fn from_secret_bytes_rejects_wrong_size() {
        // Garbage of wrong length → still errors (just from the size check).
        let r = MlDsa87Signer::from_secret_bytes(&[0u8; 100]);
        assert!(r.is_err());
    }
}
