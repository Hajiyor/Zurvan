use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem768};
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519StaticSecret};
use zurvan_common::{Result, ZurvanError};

use crate::kdf::hkdf_sha256;
use crate::secret::SecretKey;

pub struct X25519Keypair {
    secret: X25519StaticSecret,
    public: X25519Public,
}

impl std::fmt::Debug for X25519Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X25519Keypair")
            .field("public_hex", &hex_prefix(self.public.as_bytes()))
            .finish_non_exhaustive()
    }
}

impl X25519Keypair {
    pub fn generate() -> Self {
        let secret = X25519StaticSecret::random_from_rng(OsRng);
        let public = X25519Public::from(&secret);
        Self { secret, public }
    }

    pub fn from_secret_bytes(bytes: [u8; 32]) -> Self {
        let secret = X25519StaticSecret::from(bytes);
        let public = X25519Public::from(&secret);
        Self { secret, public }
    }

    pub fn public_bytes(&self) -> &[u8; 32] {
        self.public.as_bytes()
    }

    pub fn secret_key(&self) -> SecretKey<32> {
        SecretKey::new(self.secret.to_bytes())
    }

    pub fn diffie_hellman(&self, peer_public: &[u8; 32]) -> SecretKey<32> {
        let peer = X25519Public::from(*peer_public);
        let shared = self.secret.diffie_hellman(&peer);
        SecretKey::new(shared.to_bytes())
    }

    pub fn diffie_hellman_checked(&self, peer_public: &[u8; 32]) -> Option<SecretKey<32>> {
        let peer = X25519Public::from(*peer_public);
        let shared = self.secret.diffie_hellman(&peer);
        shared
            .was_contributory()
            .then(|| SecretKey::new(shared.to_bytes()))
    }
}

pub struct MlKem768Keypair {
    dk: <MlKem768 as KemCore>::DecapsulationKey,
    ek: <MlKem768 as KemCore>::EncapsulationKey,
}

impl std::fmt::Debug for MlKem768Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlKem768Keypair")
            .field("ek_len", &self.encapsulation_key_bytes().len())
            .finish_non_exhaustive()
    }
}

impl MlKem768Keypair {
    pub fn generate() -> Self {
        let (dk, ek) = MlKem768::generate(&mut OsRng);
        Self { dk, ek }
    }

    pub fn encapsulation_key_bytes(&self) -> Vec<u8> {
        self.ek.as_bytes().as_slice().to_vec()
    }

    pub fn decapsulation_key_bytes(&self) -> Vec<u8> {
        self.dk.as_bytes().as_slice().to_vec()
    }

    pub fn encapsulate(peer_ek_bytes: &[u8]) -> Result<(Vec<u8>, SecretKey<32>)> {
        let encoded = Encoded::<<MlKem768 as KemCore>::EncapsulationKey>::try_from(peer_ek_bytes)
            .map_err(|_| {
            ZurvanError::Protocol(format!(
                "invalid ML-KEM-768 encapsulation key length: {}",
                peer_ek_bytes.len()
            ))
        })?;
        let peer_ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(&encoded);
        let (ct, ss) = peer_ek
            .encapsulate(&mut OsRng)
            .map_err(|()| ZurvanError::Protocol("ML-KEM-768 encapsulation failed".to_owned()))?;
        let mut ss_arr = [0_u8; 32];
        ss_arr.copy_from_slice(ss.as_slice());
        Ok((ct.as_slice().to_vec(), SecretKey::new(ss_arr)))
    }

    pub fn decapsulate(&self, ct_bytes: &[u8]) -> Result<SecretKey<32>> {
        let ct = Ciphertext::<MlKem768>::try_from(ct_bytes).map_err(|_| {
            ZurvanError::Protocol(format!(
                "invalid ML-KEM-768 ciphertext length: {}",
                ct_bytes.len()
            ))
        })?;
        let ss = self
            .dk
            .decapsulate(&ct)
            .map_err(|()| ZurvanError::Protocol("ML-KEM-768 decapsulation failed".to_owned()))?;
        let mut ss_arr = [0_u8; 32];
        ss_arr.copy_from_slice(ss.as_slice());
        Ok(SecretKey::new(ss_arr))
    }

    pub const ENCAPSULATION_KEY_LEN: usize = 1184;
}

#[derive(Debug, Clone, Copy)]
pub struct HybridKeyExchange;

impl HybridKeyExchange {
    pub fn combine(
        x25519_ss: &SecretKey<32>,
        mlkem_ss: &SecretKey<32>,
        salt: &[u8],
        info: &[u8],
    ) -> Result<SecretKey<32>> {
        let mut ikm = [0_u8; 64];
        ikm[..32].copy_from_slice(x25519_ss.as_bytes());
        ikm[32..].copy_from_slice(mlkem_ss.as_bytes());
        let mut out = [0_u8; 32];
        hkdf_sha256(salt, &ikm, info, &mut out)?;
        zeroize::Zeroize::zeroize(&mut ikm);
        Ok(SecretKey::new(out))
    }
}

fn hex_prefix(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(8);
    for b in bytes.iter().take(4) {
        let _ = write!(s, "{b:02x}");
    }
    s
}
