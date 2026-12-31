#![forbid(unsafe_code)]

pub mod aead;
pub mod hw;
pub mod kdf;
pub mod kex;
pub mod noise;
pub mod replay;
pub mod secret;
pub mod sig;

pub use aead::{AeadAlgorithm, AeadCipher};
pub use hw::HardwareCryptoCaps;
pub use kdf::{
    blake3_derive_key, blake3_hash, blake3_keyed_mac, constant_time_eq, hkdf_sha256, hmac_sha256,
    hmac_sha256_verify, hmac_sha512,
};
pub use kex::{HybridKeyExchange, MlKem768Keypair, X25519Keypair};
pub use noise::{
    DNSTT_NOISE_PROLOGUE, NOISE_IK_PROTOCOL_NAME, NOISE_NK_PROTOCOL_NAME, NoiseCipherState,
    NoiseIkInitiator, NoiseNkInitiator, NoiseNkResponder, NoiseStream, NoiseTransport, blake2s_256,
    decode_hex_key, encode_hex_key, generate_noise_keypair,
};
pub use replay::ReplayFilter;
pub use secret::{SecretBytes, SecretKey};
pub use sig::verify_x509_tls13_signature;

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn decode_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc7748_x25519_known_answer_vector() {
        let alice_priv: [u8; 32] =
            decode_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
                .try_into()
                .unwrap();
        let alice_pub_expected: [u8; 32] =
            decode_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
                .try_into()
                .unwrap();
        let bob_priv: [u8; 32] =
            decode_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
                .try_into()
                .unwrap();
        let shared_expected: [u8; 32] =
            decode_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
                .try_into()
                .unwrap();

        let alice = X25519Keypair::from_secret_bytes(alice_priv);
        assert_eq!(alice.public_bytes(), &alice_pub_expected);

        let bob = X25519Keypair::from_secret_bytes(bob_priv);
        let ss_ab = alice.diffie_hellman(bob.public_bytes());
        let ss_ba = bob.diffie_hellman(alice.public_bytes());
        assert_eq!(ss_ab.as_bytes(), &shared_expected);
        assert!(ss_ab.ct_eq(&ss_ba));
    }

    #[test]
    fn nist_fips203_mlkem768_and_hybrid_key_exchange() {
        let server_pq = MlKem768Keypair::generate();
        let ek_bytes = server_pq.encapsulation_key_bytes();
        assert_eq!(ek_bytes.len(), 1184);

        let (ct, client_ss) = MlKem768Keypair::encapsulate(&ek_bytes).unwrap();
        assert_eq!(ct.len(), 1088);

        let server_ss = server_pq.decapsulate(&ct).unwrap();
        assert!(client_ss.ct_eq(&server_ss));

        let alice_x = X25519Keypair::generate();
        let bob_x = X25519Keypair::generate();
        let x_ss_a = alice_x.diffie_hellman(bob_x.public_bytes());
        let x_ss_b = bob_x.diffie_hellman(alice_x.public_bytes());

        let h_a = HybridKeyExchange::combine(&x_ss_a, &client_ss, b"zurvan", b"vless-pq").unwrap();
        let h_b = HybridKeyExchange::combine(&x_ss_b, &server_ss, b"zurvan", b"vless-pq").unwrap();
        assert!(h_a.ct_eq(&h_b));
        assert!(format!("{h_a:?}").contains("[REDACTED]"));
    }

    #[test]
    fn blake3_and_aead_roundtrip_and_tamper_rejection() {
        let empty_expected =
            decode_hex("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");
        assert_eq!(blake3_hash(b"").as_slice(), empty_expected.as_slice());

        let key32 = blake3_derive_key("zurvan aead test", b"master-psk");
        let nonce = [0x42_u8; 12];

        for alg in [
            AeadAlgorithm::Aes128Gcm,
            AeadAlgorithm::Aes256Gcm,
            AeadAlgorithm::ChaCha20Poly1305,
        ] {
            let cipher = AeadCipher::new(alg, &key32[..alg.key_len()]).unwrap();
            let mut buf = b"hello post-quantum zurvan".to_vec();
            cipher.encrypt_in_place(&nonce, b"aad", &mut buf).unwrap();
            assert_eq!(buf.len(), 25 + 16);

            let mut tampered = buf.clone();
            tampered[0] ^= 0x01;
            assert!(
                cipher
                    .decrypt_in_place(&nonce, b"aad", &mut tampered)
                    .is_err()
            );

            cipher.decrypt_in_place(&nonce, b"aad", &mut buf).unwrap();
            assert_eq!(buf, b"hello post-quantum zurvan");
        }
    }

    #[test]
    fn replay_filter_rejects_duplicates_and_rotates() {
        let filter = ReplayFilter::new(Duration::from_millis(50), 1024);
        assert!(filter.check_and_insert(b"session-nonce-1"));
        assert!(!filter.check_and_insert(b"session-nonce-1"));
        assert!(filter.check_and_insert(b"session-nonce-2"));

        let caps = HardwareCryptoCaps::detect();
        assert_ne!(caps.arch, "");
    }

    #[test]
    fn x25519_checked_rejects_low_order_key_and_replay_filter_fails_closed() {
        let kp = X25519Keypair::generate();
        assert!(kp.diffie_hellman_checked(&[0_u8; 32]).is_none());

        let other = X25519Keypair::generate();
        assert!(kp.diffie_hellman_checked(other.public_bytes()).is_some());

        let filter = ReplayFilter::new(Duration::from_secs(60), 64);
        for i in 0..64_u32 {
            assert!(filter.check_and_insert(&i.to_le_bytes()));
        }
        // Capacity reached inside window: new token rejected, old token still rejected
        assert!(!filter.check_and_insert(b"overflow-token"));
        assert!(!filter.check_and_insert(&0_u32.to_le_bytes()));
    }
}
