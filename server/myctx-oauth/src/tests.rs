use std::time::Duration;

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

#[test]
fn auth_cookie_builds_exact_security_attributes_for_http_and_https() {
    let https_set = AuthCookie::WebSession.build_set(true, "lc_ws_abc", Duration::from_secs(3600));
    assert_eq!(
        https_set,
        "__Host-lc_session=lc_ws_abc; HttpOnly; SameSite=Lax; Secure; Path=/; Max-Age=3600"
    );

    let http_set = AuthCookie::AuthTx.build_set(false, "lc_tx_xyz", Duration::from_secs(300));
    assert_eq!(
        http_set,
        "lc_tx=lc_tx_xyz; HttpOnly; SameSite=Lax; Path=/; Max-Age=300"
    );

    let http_clear = AuthCookie::AuthTx.build_clear(false);
    assert_eq!(
        http_clear,
        "lc_tx=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
    );

    let https_clear = AuthCookie::InviteCsrf.build_clear(true);
    assert_eq!(
        https_clear,
        "__Host-lc_invite_csrf=; HttpOnly; SameSite=Lax; Secure; Path=/; Max-Age=0"
    );
}

#[test]
fn validate_oidc_endpoint_url_blocks_rfc6890_non_public_ips_on_non_issuer_origins()
-> anyhow::Result<()> {
    let issuer = url::Url::parse("https://id.example.com/auth/v1")?;
    [
        "https://127.0.0.1/jwks",
        "https://10.0.0.1/jwks",
        "https://100.64.0.10/jwks",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/jwks",
        "https://[fc00::1]/jwks",
        "https://[fe80::1]/jwks",
        "https://[::ffff:127.0.0.1]/jwks",
        "https://[64:ff9b::127.0.0.1]/jwks",
        "https://[2001::1]/jwks",
        "https://[2002:7f00:1::1]/jwks",
        "https://[5f00::1]/jwks",
        "https://localhost/jwks",
    ]
    .into_iter()
    .for_each(|blocked| {
        assert!(
            broker::validate_oidc_endpoint_url(blocked, "jwks_uri", &issuer, false).is_err(),
            "expected SSRF guard to block {blocked}"
        );
    });
    // Hostnames are not resolved, so a provider may use a private address behind a name.
    broker::validate_oidc_endpoint_url(
        "https://keys.example.net/jwks",
        "jwks_uri",
        &issuer,
        false,
    )?;
    assert!(
        broker::validate_oidc_endpoint_url(
            "https://142.250.185.109/jwks",
            "jwks_uri",
            &issuer,
            false
        )
        .is_ok()
    );
    assert!(
        broker::validate_oidc_endpoint_url(
            "https://[2607:f8b0:4005:80b::2005]/jwks",
            "jwks_uri",
            &issuer,
            false
        )
        .is_ok()
    );
    Ok(())
}
