use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, ED25519, RSA_PSS_2048_8192_SHA256,
    RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512, UnparsedPublicKey, VerificationAlgorithm,
};
use zurvan_common::{Result, ZurvanError};

pub fn verify_x509_tls13_signature(
    cert_der: &[u8],
    scheme: u16,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let alg: &dyn VerificationAlgorithm = match scheme {
        0x0403 => &ECDSA_P256_SHA256_ASN1,
        0x0503 => &ECDSA_P384_SHA384_ASN1,
        0x0807 => &ED25519,
        0x0804 => &RSA_PSS_2048_8192_SHA256,
        0x0805 => &RSA_PSS_2048_8192_SHA384,
        0x0806 => &RSA_PSS_2048_8192_SHA512,
        other => {
            return Err(ZurvanError::Protocol(format!(
                "unsupported TLS 1.3 CertificateVerify signature scheme: {other:#06x}"
            )));
        }
    };
    let pubkey_bytes = extract_x509_spki_key_bytes(cert_der)?;
    UnparsedPublicKey::new(alg, pubkey_bytes)
        .verify(message, signature)
        .map_err(|_| {
            ZurvanError::Protocol("TLS 1.3 CertificateVerify signature mismatch".to_owned())
        })
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return Err(ZurvanError::Protocol("truncated DER TLV header".to_owned()));
    }
    let tag = input[0];
    let first_len = input[1];
    let (content_len, hdr_len) = if (first_len & 0x80) == 0 {
        (usize::from(first_len), 2_usize)
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(ZurvanError::Protocol(
                "invalid DER length encoding".to_owned(),
            ));
        }
        let mut len = 0_usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + count)
    };
    let end = hdr_len
        .checked_add(content_len)
        .filter(|&e| e <= input.len())
        .ok_or_else(|| ZurvanError::Protocol("truncated DER TLV value".to_owned()))?;
    Ok((tag, &input[hdr_len..end], &input[end..]))
}

fn extract_x509_spki_key_bytes(cert_der: &[u8]) -> Result<&[u8]> {
    let (cert_tag, cert_body, _) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 {
        return Err(ZurvanError::Protocol("X.509 cert not SEQUENCE".to_owned()));
    }
    let (tbs_tag, mut tbs, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return Err(ZurvanError::Protocol(
            "X.509 tbsCertificate not SEQUENCE".to_owned(),
        ));
    }
    if tbs.first() == Some(&0xa0) {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    for _ in 0..5 {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    let (spki_tag, spki_body, _) = read_der_tlv(tbs)?;
    if spki_tag != 0x30 {
        return Err(ZurvanError::Protocol(
            "X.509 SubjectPublicKeyInfo not SEQUENCE".to_owned(),
        ));
    }
    let (_, _, after_alg) = read_der_tlv(spki_body)?;
    let (bits_tag, bits_body, _) = read_der_tlv(after_alg)?;
    if bits_tag != 0x03 || bits_body.len() < 2 || bits_body[0] != 0x00 {
        return Err(ZurvanError::Protocol(
            "X.509 subjectPublicKey not valid BIT STRING".to_owned(),
        ));
    }
    Ok(&bits_body[1..])
}
