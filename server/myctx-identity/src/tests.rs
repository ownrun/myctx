use super::*;

#[test]
fn pkce_s256_and_identity_id_roundtrip() {
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    assert_eq!(compute_pkce_s256(verifier), expected);

    let encoded = encode_identity_id("https://auth.example.com/auth/v1", "user-sub-123");
    assert_eq!(
        decode_identity_id(&encoded),
        Some((
            "https://auth.example.com/auth/v1".to_string(),
            "user-sub-123".to_string()
        ))
    );
    assert!(decode_identity_id("not-valid-base64!!!").is_none());
    assert!(decode_identity_id("").is_none());
    assert!(
        decode_identity_id(&encode_identity_id(
            "https://auth.example.com/auth/v1",
            "user-sub-123 "
        ))
        .is_none()
    );
    assert!(
        decode_identity_id(&encode_identity_id(
            "https://auth.example.com/auth/v1",
            " user-sub-123"
        ))
        .is_none()
    );
}
