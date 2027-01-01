use std::collections::HashMap;

use rstest::rstest;
use serde_json::{Value, json};

use super::*;
use crate::fake_server::{Fake, REVISION, id, login, target, user_key_bytes};
use crate::items::list_items;
use crate::reveal::reveal;

#[tokio::test]
async fn an_approval_fits_only_its_purpose_and_login() -> anyhow::Result<()> {
    let fake = Fake::new().await?;
    let (sign_in, key) = fake.approve(target(1, "password")).await?;
    let copy = SignIn::from_bytes(&sign_in.to_bytes()?)?;
    let list = list_items(&fake.login, sign_in, key, &fake.allowed).await;
    assert!(matches!(list, Err(Error::OtherApproval)));

    let Answer::Approved(key) = copy.poll(&fake.allowed).await? else {
        anyhow::bail!("not approved");
    };
    let bob = login(fake.login.server.as_str(), "bob@example.com")?;
    let other = reveal(&bob, copy, key, &fake.allowed).await;
    assert!(matches!(other, Err(Error::OtherApproval)));
    Ok(())
}

#[tokio::test]
async fn understands_waiting_denied_and_gone() -> anyhow::Result<()> {
    const PATH: &str = "/api/auth-requests/";
    let fake = Fake::new().await?;
    let sign_in = fake.ask(None).await?;

    fake.replace(PATH, 429, "");
    assert!(matches!(
        sign_in.poll(&fake.allowed).await?,
        Answer::Waiting
    ));
    // Only Bitwarden keeps a denied request.
    let denied =
        json!({"id": id(900), "requestApproved": false, "responseDate": REVISION, "key": null});
    fake.replace(PATH, 200, denied.to_string());
    assert!(matches!(sign_in.poll(&fake.allowed).await?, Answer::Denied));
    // Not a denial: Vaultwarden says 400 also for a changed IP address, and Bitwarden 404 for an expired request.
    fake.replace(PATH, 400, "");
    assert!(matches!(sign_in.poll(&fake.allowed).await?, Answer::Gone));
    fake.replace(PATH, 404, "");
    assert!(matches!(sign_in.poll(&fake.allowed).await?, Answer::Gone));
    fake.replace(PATH, 500, "");
    assert!(matches!(
        sign_in.poll(&fake.allowed).await,
        Err(Error::Status(500))
    ));

    fake.change(|state| {
        state.replaced.clear();
        state.approved_key = Some(user_key_bytes());
    });
    let Answer::Approved(key) = sign_in.poll(&fake.allowed).await? else {
        anyhow::bail!("not approved");
    };
    let mut saved: Value = serde_json::from_slice(sign_in.to_bytes()?.expose())?;
    saved["expires_at"] = json!("2026-01-01T00:00:00Z");
    let expired = SignIn::from_bytes(&saved.to_string().into_bytes().into())?;
    assert!(matches!(expired.poll(&fake.allowed).await?, Answer::Gone));
    let late = list_items(&fake.login, expired, key, &fake.allowed).await;
    assert!(matches!(late, Err(Error::Expired)));
    Ok(())
}

#[rstest]
#[case::unrelated(json!({}))]
#[case::other_request(json!({"id": id(901), "requestApproved": false, "responseDate": REVISION}))]
#[case::no_decision(json!({"id": id(900), "responseDate": REVISION, "key": "4.AAAA"}))]
#[case::no_key(json!({"id": id(900), "requestApproved": true, "responseDate": REVISION, "key": null}))]
#[case::empty_key(json!({"id": id(900), "requestApproved": true, "responseDate": REVISION, "key": ""}))]
#[tokio::test]
async fn refuses_answers_that_do_not_fit_the_request(#[case] answer: Value) -> anyhow::Result<()> {
    let fake = Fake::new().await?;
    let sign_in = fake.ask(None).await?;
    fake.replace("/api/auth-requests/", 200, answer.to_string());
    let refused = sign_in.poll(&fake.allowed).await;
    assert!(matches!(refused, Err(Error::UnexpectedAnswer)));
    Ok(())
}

#[tokio::test]
async fn a_saved_request_for_a_wrong_address_does_not_open() -> anyhow::Result<()> {
    let fake = Fake::new().await?;
    let sign_in = fake.ask(None).await?;
    let mut saved: Value = serde_json::from_slice(sign_in.to_bytes()?.expose())?;
    assert_eq!(saved["server"], fake.login.server.as_str());
    saved["server"] = json!("http://127.0.0.1:1/\tb");
    let refused = SignIn::from_bytes(&saved.to_string().into_bytes().into());
    assert!(matches!(refused, Err(Error::InvalidSavedData)));
    Ok(())
}

#[tokio::test]
async fn errors_do_not_quote_secrets() -> anyhow::Result<()> {
    let fake = Fake::new().await?;
    let sign_in = fake.ask(None).await?;
    let mut saved: Value = serde_json::from_slice(sign_in.to_bytes()?.expose())?;
    let code = saved["access_code"].as_str().unwrap_or_default().to_owned();
    // Nobody listens there.
    saved["server"] = json!("http://127.0.0.1:1");
    let unreachable = SignIn::from_bytes(&saved.to_string().into_bytes().into())?;
    let Err(error) = unreachable.poll(&fake.allowed).await else {
        anyhow::bail!("connected to nobody");
    };
    assert!(matches!(error, Error::Connection(_)));
    assert!(!format!("{error:?}").contains(&code));

    // The parser itself quotes this value.
    let answer = r#"{"requestApproved": "SECRET"}"#;
    let quoted = serde_json::from_str::<HashMap<String, bool>>(answer).err();
    assert!(quoted.is_some_and(|error| error.to_string().contains("SECRET")));
    fake.replace("/api/auth-requests/", 200, answer);
    let Err(error) = sign_in.poll(&fake.allowed).await else {
        anyhow::bail!("took a wrong answer");
    };
    assert!(!format!("{error:?} {error}").contains("SECRET"));
    Ok(())
}

#[rstest]
#[case(400, "{}".to_owned(), "LoginRefused")]
#[case(401, String::new(), "LoginRefused")]
#[case(400, r#"{"error": "invalid_client_version"}"#.to_owned(), "NewEncryption")]
#[case(302, String::new(), "Redirect")]
#[case(503, String::new(), "Status(503)")]
#[case(200, "<html>".to_owned(), "UnexpectedAnswer")]
#[case(200, "[".repeat(100_000), "UnexpectedAnswer")]
#[case(200, "x".repeat(2 * 1024 * 1024 + 1), "TooLarge(2097152)")]
#[tokio::test]
async fn refuses_other_answers_to_the_api_key(
    #[case] status: u16,
    #[case] body: String,
    #[case] expected: &str,
) -> anyhow::Result<()> {
    let fake = Fake::new().await?;
    check_login(&fake.login, &fake.allowed).await?;
    fake.replace("/identity/", status, body);
    let refused = check_login(&fake.login, &fake.allowed).await.err();
    assert_eq!(
        refused.map(|error| format!("{error:?}")).as_deref(),
        Some(expected)
    );
    Ok(())
}

#[tokio::test]
async fn asks_nobody_if_the_email_address_belongs_to_another_account() -> anyhow::Result<()> {
    let fake = Fake::new().await?;
    let bob = login(fake.login.server.as_str(), "bob@example.com")?;
    let refused = check_login(&bob, &fake.allowed).await;
    assert!(matches!(refused, Err(Error::LoginRefused)));
    let refused = start(&bob, None, &fake.allowed).await;
    assert!(matches!(refused, Err(Error::LoginRefused)));
    assert_eq!(fake.body_of("/api/auth-requests"), "");

    fake.change(|state| state.vault["profile"]["email"] = json!("Alice@Example.com"));
    check_login(&fake.login, &fake.allowed).await?;
    Ok(())
}

#[tokio::test]
async fn debug_shows_no_secret() -> anyhow::Result<()> {
    let fake = Fake::new().await?;
    let passport = || target(6, "identity.passportNumber");
    let (sign_in, approval) = fake.approve(passport()).await?;
    let saved: Value = serde_json::from_slice(sign_in.to_bytes()?.expose())?;
    let client_id = id(1).to_string();
    let sealed = approval.as_ref().expose().to_owned();
    let revealed = fake.reveal(passport()).await?;
    let shown = format!(
        "{:?} {sign_in:?} {:?} {revealed:?}",
        fake.login,
        Answer::Approved(approval)
    );
    assert!(shown.contains("alice@example.com"));
    [
        saved["access_code"].as_str(),
        saved["private_key"].as_str(),
        Some(&client_id),
        Some(&sealed),
        Some("API+KEY&"),
        Some(revealed.secret.as_ref().expose()),
    ]
    .into_iter()
    .for_each(|secret| {
        assert!(
            secret.is_some_and(|secret| !shown.contains(secret)),
            "{secret:?} in {shown}"
        );
    });
    Ok(())
}
