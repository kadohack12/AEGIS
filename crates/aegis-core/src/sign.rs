//! Ed25519 keys and signatures, shared by the RoE and the audit trail.
//!
//! Two things are signed in AEGIS and both use this module, so there is exactly
//! one implementation to audit:
//!
//! * the **Rules of Engagement**, as a detached signature over the raw bytes of
//!   the file. A single changed byte — a widened CIDR, a moved `valid_until` —
//!   invalidates it, because the signature covers the file and not the parsed
//!   structure. A domain prefix keeps a RoE signature from being replayed as
//!   anything else.
//! * the **audit records**, through [`Signer::sign`] over the record hash.
//!
//! Keys and signatures travel as lowercase hexadecimal text. The secret key is
//! a 32-byte seed; nothing here writes a key, and `Signer`'s `Debug` prints the
//! public half only.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use thiserror::Error;

/// Prefix of every message signed as a RoE, so a signature made for another
/// purpose cannot be replayed as one.
pub const ROE_DOMAIN: &[u8] = b"AEGIS-ROE-v1\n";

/// Everything that can go wrong with a key, a signature or a random source.
#[derive(Debug, Error)]
pub enum KeyError {
    #[error("a key is 32 bytes (64 hex characters), found {0}")]
    Length(usize),
    #[error("the key is not valid hexadecimal")]
    Hex,
    #[error("reading {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("the public key is not a valid ed25519 point")]
    Public,
    #[error("the signature is not 64 bytes of hexadecimal")]
    Signature,
    #[error("the signature does not match the content and the public key")]
    Mismatch,
    #[error("the operating system refused to provide randomness: {0}")]
    Random(getrandom::Error),
}

/// Lowercase hexadecimal, no prefix.
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)]);
        out.push(HEX[usize::from(byte & 0x0f)]);
    }
    out
}

const HEX: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

/// Decodes hexadecimal, accepting either case and no separators.
pub fn from_hex(text: &str) -> Result<Vec<u8>, KeyError> {
    let text = text.trim();
    if text.len() % 2 != 0 {
        return Err(KeyError::Hex);
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    for pair in bytes.chunks(2) {
        let high = nibble(pair[0])?;
        let low = nibble(pair[1])?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

fn nibble(byte: u8) -> Result<u8, KeyError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(KeyError::Hex),
    }
}

/// 32 bytes from the operating system's cryptographic source.
pub fn random_seed() -> Result<[u8; 32], KeyError> {
    let mut seed = [0_u8; 32];
    getrandom::fill(&mut seed).map_err(KeyError::Random)?;
    Ok(seed)
}

/// An Ed25519 secret key that signs audit records and RoE files.
#[derive(Clone)]
pub struct Signer {
    key: SigningKey,
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signer")
            .field("public", &self.public_hex())
            .finish_non_exhaustive()
    }
}

impl Signer {
    /// Builds a signer from a 32-byte seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(seed),
        }
    }

    /// Builds a signer from 64 hex characters.
    pub fn from_hex(text: &str) -> Result<Self, KeyError> {
        let bytes = from_hex(text)?;
        let seed: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| KeyError::Length(bytes.len()))?;
        Ok(Self::from_seed(&seed))
    }

    /// Reads a hex seed from a file. Surrounding whitespace is ignored, so a
    /// trailing newline is fine.
    pub fn from_file(path: &Path) -> Result<Self, KeyError> {
        let text = std::fs::read_to_string(path).map_err(|source| KeyError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_hex(&text)
    }

    /// The seed as 64 hex characters. Only `keygen` should ever write this out.
    #[must_use]
    pub fn secret_hex(&self) -> String {
        to_hex(&self.key.to_bytes())
    }

    /// The public key as 64 hex characters.
    #[must_use]
    pub fn public_hex(&self) -> String {
        to_hex(self.key.verifying_key().as_bytes())
    }

    /// Signs a message, returning the 64-byte signature.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.key.sign(message).to_bytes()
    }
}

/// Generates a keypair, returned as `(secret_hex, public_hex)`.
pub fn generate_keypair() -> Result<(String, String), KeyError> {
    let seed = random_seed()?;
    let signer = Signer::from_seed(&seed);
    Ok((signer.secret_hex(), signer.public_hex()))
}

/// Parses a public key from hex.
pub fn parse_public(text: &str) -> Result<VerifyingKey, KeyError> {
    let bytes = from_hex(text)?;
    let raw: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| KeyError::Length(bytes.len()))?;
    VerifyingKey::from_bytes(&raw).map_err(|_| KeyError::Public)
}

/// Verifies a hex signature over a message with a hex public key.
pub fn verify_hex(public_hex: &str, message: &[u8], signature_hex: &str) -> Result<bool, KeyError> {
    let key = parse_public(public_hex)?;
    let bytes = from_hex(signature_hex)?;
    let raw: [u8; 64] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| KeyError::Signature)?;
    Ok(key
        .verify_strict(message, &Signature::from_bytes(&raw))
        .is_ok())
}

/// The bytes a RoE signature actually covers.
#[must_use]
pub fn roe_message(roe_bytes: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(ROE_DOMAIN.len() + roe_bytes.len());
    message.extend_from_slice(ROE_DOMAIN);
    message.extend_from_slice(roe_bytes);
    message
}

/// Signs the raw bytes of a RoE file; returns the signature as hex.
pub fn sign_roe(roe_bytes: &[u8], secret_hex: &str) -> Result<String, KeyError> {
    let signer = Signer::from_hex(secret_hex)?;
    Ok(to_hex(&signer.sign(&roe_message(roe_bytes))))
}

/// Verifies a detached RoE signature. Malformed input is an error, never a pass.
pub fn verify_roe(roe_bytes: &[u8], public_hex: &str, signature_hex: &str) -> Result<(), KeyError> {
    let key = parse_public(public_hex)?;
    let bytes = from_hex(signature_hex)?;
    let raw: [u8; 64] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| KeyError::Signature)?;
    key.verify_strict(&roe_message(roe_bytes), &Signature::from_bytes(&raw))
        .map_err(|_| KeyError::Mismatch)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROE: &[u8] = b"scope:\n  domains: [acme.example]\n";

    #[test]
    fn hex_roundtrip_is_exact() {
        let bytes: Vec<u8> = (0..=255).collect();
        let text = to_hex(&bytes);
        assert_eq!(text.len(), 512);
        assert_eq!(from_hex(&text).unwrap(), bytes);
        assert_eq!(from_hex(&text.to_uppercase()).unwrap(), bytes);
        assert_eq!(from_hex(" 00ff \n").unwrap(), vec![0x00, 0xff]);
    }

    #[test]
    fn odd_length_and_non_hex_are_refused() {
        assert!(matches!(from_hex("abc"), Err(KeyError::Hex)));
        assert!(matches!(from_hex("zz"), Err(KeyError::Hex)));
        assert!(matches!(from_hex("0g"), Err(KeyError::Hex)));
    }

    #[test]
    fn a_signature_verifies_only_against_its_own_message_and_key() {
        let signer = Signer::from_seed(&[7_u8; 32]);
        let other = Signer::from_seed(&[8_u8; 32]);
        let message = b"aegis audit record";
        let signature = to_hex(&signer.sign(message));

        assert!(verify_hex(&signer.public_hex(), message, &signature).unwrap());
        assert!(!verify_hex(&signer.public_hex(), b"other", &signature).unwrap());
        assert!(!verify_hex(&other.public_hex(), message, &signature).unwrap());
    }

    #[test]
    fn signatures_stay_compatible_with_the_records_v0_3_wrote() {
        // RFC 8032 signatures are deterministic, and `ed25519-dalek` 3 signs
        // exactly as 2 did. Pinning one vector means a dependency bump cannot
        // quietly invalidate every audit log already written.
        let signer = Signer::from_seed(&[7_u8; 32]);
        assert_eq!(
            signer.public_hex(),
            "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c"
        );
        assert_eq!(
            to_hex(&signer.sign(b"aegis audit record")),
            "793b34737caf719e0761af21cdd0b692eee93ec01af054f3a86ed39e6b1c3920\
             b6e52358b717eda23e838e39112dee90732752bef61db197c5a62dd07a9c190f"
        );
    }

    #[test]
    fn a_flipped_bit_invalidates_the_signature() {
        let signer = Signer::from_seed(&[9_u8; 32]);
        let message = b"payload";
        let mut raw = signer.sign(message);
        raw[0] ^= 0b0000_0001;
        assert!(!verify_hex(&signer.public_hex(), message, &to_hex(&raw)).unwrap());
    }

    #[test]
    fn the_seed_file_may_end_with_a_newline() {
        let dir = std::env::temp_dir().join(format!("aegis-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.key");
        let seed = [3_u8; 32];
        std::fs::write(&path, format!("{}\n", to_hex(&seed))).unwrap();

        let signer = Signer::from_file(&path).unwrap();
        assert_eq!(signer.public_hex(), Signer::from_seed(&seed).public_hex());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_short_seed_is_refused() {
        assert!(matches!(Signer::from_hex("0011"), Err(KeyError::Length(2))));
    }

    #[test]
    fn two_generated_seeds_differ() {
        let a = random_seed().unwrap();
        let b = random_seed().unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [0_u8; 32]);
    }

    #[test]
    fn a_generated_keypair_signs_and_verifies_a_roe() {
        let (secret, public) = generate_keypair().unwrap();
        let signature = sign_roe(ROE, &secret).unwrap();
        assert!(verify_roe(ROE, &public, &signature).is_ok());
    }

    #[test]
    fn a_single_changed_byte_invalidates_the_roe_signature() {
        let (secret, public) = generate_keypair().unwrap();
        let signature = sign_roe(ROE, &secret).unwrap();
        let tampered = b"scope:\n  domains: [acme.example2]\n";
        assert!(matches!(
            verify_roe(tampered, &public, &signature),
            Err(KeyError::Mismatch)
        ));
    }

    #[test]
    fn the_wrong_key_or_a_malformed_signature_is_refused() {
        let (secret, _) = generate_keypair().unwrap();
        let (_, other) = generate_keypair().unwrap();
        let signature = sign_roe(ROE, &secret).unwrap();

        assert!(matches!(
            verify_roe(ROE, &other, &signature),
            Err(KeyError::Mismatch)
        ));
        assert!(verify_roe(ROE, "zz", &signature).is_err());
        assert!(verify_roe(ROE, &other, "").is_err());
        assert!(verify_roe(ROE, &other, &signature[..127]).is_err());
        assert!(sign_roe(ROE, "not-a-key").is_err());
    }

    #[test]
    fn a_roe_signature_is_not_a_signature_over_the_bare_bytes() {
        // Domain separation: a signature over the file content alone must not
        // pass as a RoE signature.
        let signer = Signer::from_seed(&[11_u8; 32]);
        let bare = to_hex(&signer.sign(ROE));
        assert!(matches!(
            verify_roe(ROE, &signer.public_hex(), &bare),
            Err(KeyError::Mismatch)
        ));
    }
}
