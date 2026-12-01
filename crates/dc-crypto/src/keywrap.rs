//! ML-KEM-768 key wrap for optional master-key export (DeviceCryptor-only).

use ::kem::{Decapsulate, Encapsulate};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::array::Array;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use rand_core::OsRng;
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{secure_eq, Aes256Xts};

type HmacSha256 = Hmac<Sha256>;
const WRAP_INFO: &[u8] = b"DeviceCryptor/ML-KEM-wrap/v2";
const TAG_LEN: usize = 32;

#[derive(Debug, Error)]
pub enum KeyWrapError {
    #[error("kem failure")]
    Kem,
    #[error("invalid ciphertext")]
    Ciphertext,
    #[error("payload too large or misaligned")]
    Payload,
    #[error("aes-xts: {0}")]
    Xts(#[from] crate::XtsError),
}

#[derive(Clone)]
pub struct WrappedKey {
    pub encapsulated_key: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

fn derive_wrap_keys(shared: &[u8]) -> Result<Zeroizing<[u8; 96]>, KeyWrapError> {
    let hk = Hkdf::<Sha256>::new(None, shared);
    let mut keys = Zeroizing::new([0u8; 96]);
    hk.expand(WRAP_INFO, keys.as_mut())
        .map_err(|_| KeyWrapError::Kem)?;
    Ok(keys)
}

fn compute_tag(mac_key: &[u8], ek_ct: &[u8], body: &[u8]) -> Result<[u8; TAG_LEN], KeyWrapError> {
    let mut mac = HmacSha256::new_from_slice(mac_key).map_err(|_| KeyWrapError::Kem)?;
    mac.update(&(ek_ct.len() as u64).to_le_bytes());
    mac.update(ek_ct);
    mac.update(&(body.len() as u64).to_le_bytes());
    mac.update(body);
    Ok(mac.finalize().into_bytes().into())
}

/// Encapsulate to an ML-KEM-768 public key and seal `plaintext` with derived AES-256-XTS
/// plus an HMAC-SHA256 authentication tag (Encrypt-then-MAC).
pub fn mlkem_encapsulate_key(
    recipient_ek_bytes: &[u8],
    plaintext: &[u8],
) -> Result<WrappedKey, KeyWrapError> {
    if plaintext.is_empty() || plaintext.len() > 4096 || plaintext.len() % 16 != 0 {
        return Err(KeyWrapError::Payload);
    }
    type Ek = <MlKem768 as KemCore>::EncapsulationKey;
    let ek_arr = Array::try_from(recipient_ek_bytes).map_err(|_| KeyWrapError::Kem)?;
    let ek = Ek::from_bytes(&ek_arr);
    let (ek_ct, shared) = ek.encapsulate(&mut OsRng).map_err(|_| KeyWrapError::Kem)?;
    let keys = derive_wrap_keys(shared.as_slice())?;
    let xts = Aes256Xts::new(&keys[..64])?;
    let mut body = plaintext.to_vec();
    xts.encrypt_sector(0, &mut body)?;
    let tag = compute_tag(&keys[64..96], ek_ct.as_slice(), &body)?;
    body.extend_from_slice(&tag);
    Ok(WrappedKey {
        encapsulated_key: ek_ct.as_slice().to_vec(),
        ciphertext: body,
    })
}

pub fn mlkem_decapsulate_key(
    dk_bytes: &[u8],
    wrapped: &WrappedKey,
) -> Result<Zeroizing<Vec<u8>>, KeyWrapError> {
    if wrapped.ciphertext.len() < 16 + TAG_LEN
        || wrapped.ciphertext.len() > 4096 + TAG_LEN
        || (wrapped.ciphertext.len() - TAG_LEN) % 16 != 0
    {
        return Err(KeyWrapError::Ciphertext);
    }
    type Dk = <MlKem768 as KemCore>::DecapsulationKey;
    let dk_arr = Array::try_from(dk_bytes).map_err(|_| KeyWrapError::Kem)?;
    let dk = Dk::from_bytes(&dk_arr);
    let ek_ct = Array::try_from(wrapped.encapsulated_key.as_slice())
        .map_err(|_| KeyWrapError::Ciphertext)?;
    let shared = dk.decapsulate(&ek_ct).map_err(|_| KeyWrapError::Kem)?;
    let keys = derive_wrap_keys(shared.as_slice())?;
    let body_len = wrapped.ciphertext.len() - TAG_LEN;
    let (body, tag) = wrapped.ciphertext.split_at(body_len);
    let expected = compute_tag(&keys[64..96], ek_ct.as_slice(), body)?;
    if !secure_eq(&expected, tag) {
        return Err(KeyWrapError::Ciphertext);
    }
    let xts = Aes256Xts::new(&keys[..64])?;
    let mut pt = Zeroizing::new(body.to_vec());
    xts.decrypt_sector(0, &mut pt)?;
    Ok(pt)
}

/// Generate an ML-KEM-768 keypair; returns (encapsulation_key, decapsulation_key) bytes.
pub fn mlkem_generate_keypair() -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), KeyWrapError> {
    let (dk, ek) = MlKem768::generate(&mut OsRng);
    Ok((
        ek.as_bytes().as_slice().to_vec(),
        Zeroizing::new(dk.as_bytes().as_slice().to_vec()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_roundtrip() {
        let (ek, dk) = mlkem_generate_keypair().unwrap();
        let msg = b"0123456789abcdef0123456789abcdef"; // 32 bytes
        let wrapped = mlkem_encapsulate_key(&ek, msg).unwrap();
        let out = mlkem_decapsulate_key(&dk, &wrapped).unwrap();
        assert_eq!(&out[..], msg);
    }

    #[test]
    fn wrap_rejects_tampered_ciphertext_ek_or_wrong_dk() {
        let (ek, dk) = mlkem_generate_keypair().unwrap();
        let (_, other_dk) = mlkem_generate_keypair().unwrap();
        let msg = b"0123456789abcdef0123456789abcdef";
        let wrapped = mlkem_encapsulate_key(&ek, msg).unwrap();

        assert!(matches!(
            mlkem_decapsulate_key(&other_dk, &wrapped),
            Err(KeyWrapError::Ciphertext)
        ));

        let mut bad_ct = wrapped.clone();
        bad_ct.ciphertext[0] ^= 0x01;
        assert!(matches!(
            mlkem_decapsulate_key(&dk, &bad_ct),
            Err(KeyWrapError::Ciphertext)
        ));

        let mut bad_tag = wrapped.clone();
        *bad_tag.ciphertext.last_mut().unwrap() ^= 0x80;
        assert!(matches!(
            mlkem_decapsulate_key(&dk, &bad_tag),
            Err(KeyWrapError::Ciphertext)
        ));

        let mut bad_ek = wrapped;
        bad_ek.encapsulated_key[0] ^= 0x01;
        assert!(matches!(
            mlkem_decapsulate_key(&dk, &bad_ek),
            Err(KeyWrapError::Ciphertext)
        ));
    }

    /// NIST ACVP ML-KEM-768 keyGen FIPS203, tcId 26 (commit 65370b8).
    #[test]
    fn mlkem768_keygen_matches_nist_acvp() {
        use ml_kem::B32;
        use sha2::{Digest, Sha256};

        let d = B32::from(hex32(
            "E34A701C4C87582F42264EE422D3C684D97611F2523EFE0C998AF05056D693DC",
        ));
        let z = B32::from(hex32(
            "A85768F3486BD32A01BF9A8F21EA938E648EAE4E5448C34C3EB88820B159EEDD",
        ));
        let (dk, ek) = MlKem768::generate_deterministic(&d, &z);
        assert_eq!(
            hex::encode(Sha256::digest(ek.as_bytes())),
            "7799c9d8eef172aa78c073514f2f039c240de8c5cb61bca82ba0bc46041ce279"
        );
        assert_eq!(
            hex::encode(Sha256::digest(dk.as_bytes())),
            "104b3444c3de2b81143788d27e17648f45c80f617f906156db2258da96dead40"
        );
    }

    /// NIST ACVP ML-KEM-768 encapsulation, FIPS203 tcId 26.
    #[test]
    fn mlkem768_encap_matches_nist_acvp() {
        use ::kem::Decapsulate;
        use ml_kem::{EncapsulateDeterministic, B32};

        let case: serde_json::Value =
            serde_json::from_str(include_str!("../tests/mlkem768-acvp-encap.json")).unwrap();
        let ek_bytes = hex::decode(case["ek"].as_str().unwrap()).unwrap();
        let dk_bytes = hex::decode(case["dk"].as_str().unwrap()).unwrap();
        let m_bytes = hex::decode(case["m"].as_str().unwrap()).unwrap();
        let c_bytes = hex::decode(case["c"].as_str().unwrap()).unwrap();
        let k_bytes = hex::decode(case["k"].as_str().unwrap()).unwrap();

        type Ek = <MlKem768 as KemCore>::EncapsulationKey;
        type Dk = <MlKem768 as KemCore>::DecapsulationKey;
        let ek = Ek::from_bytes(&ml_kem::array::Array::try_from(ek_bytes.as_slice()).unwrap());
        let dk = Dk::from_bytes(&ml_kem::array::Array::try_from(dk_bytes.as_slice()).unwrap());
        let m_arr: [u8; 32] = m_bytes.as_slice().try_into().unwrap();
        let m = B32::from(m_arr);
        let (ct, shared) = ek.encapsulate_deterministic(&m).unwrap();
        assert_eq!(ct.as_slice(), c_bytes.as_slice());
        assert_eq!(shared.as_slice(), k_bytes.as_slice());
        let opened = dk.decapsulate(&ct).unwrap();
        assert_eq!(opened.as_slice(), k_bytes.as_slice());
    }

    fn hex32(s: &str) -> [u8; 32] {
        let bytes = hex::decode(s).unwrap();
        bytes.try_into().unwrap()
    }
}
