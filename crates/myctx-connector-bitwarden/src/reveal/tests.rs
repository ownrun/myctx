use rstest::rstest;
use serde_json::{Value, json};

use super::*;
use crate::crypto::CryptoError;
use crate::fake_server::{Fake, REVISION, id, organization_key_bytes, target, text};
use crate::sign_in::start;

fn error<T>(result: anyhow::Result<T>) -> Option<Error> {
    result.err()?.downcast().ok()
}

#[rstest]
#[case(1, "password", "SECRET p\u{e4}ssword")]
#[case(1, "totp", "code 8")]
#[case(1, "custom.2", "SECRET 2")]
#[case(1, "custom.4", "SECRET 3")]
#[case(2, "password", "SECRET team")]
#[case(5, "card.number", "SECRET 4111")]
#[case(6, "identity.passportNumber", "SECRET passport")]
#[case(7, "notes", "SECRET alarm")]
#[tokio::test]
async fn reveals_the_approved_secret(
    #[case] item: u128,
    #[case] secret: &str,
    #[case] expected: &str,
) -> anyhow::Result<()> {
    let fake = Fake::new().await?;
    assert_eq!(text(fake.reveal(target(item, secret)).await?), expected);
    Ok(())
}

#[rstest]
#[case::hidden_by_the_organization(3, "password")]
#[case::no_such_field(1, "custom.3")]
#[case::other_kind(1, "card.number")]
#[case::user_name_is_no_secret(1, "username")]
#[tokio::test]
async fn does_not_ask_for_what_it_cannot_show(
    #[case] item: u128,
    #[case] secret: &str,
) -> anyhow::Result<()> {
    let fake = Fake::new().await?;
    let refused = start(&fake.login, target(item, secret), &fake.allowed).await;
    assert!(matches!(refused, Err(Error::NoSuchSecret)));
    assert_eq!(fake.body_of("/api/auth-requests"), "");
    Ok(())
}

#[tokio::test]
async fn shows_no_secret_of_an_item_that_asks_for_the_master_password_again() -> anyhow::Result<()>
{
    let fake = Fake::new().await?;
    let (sign_in, key) = fake.approve(target(1, "password")).await?;
    fake.change(|state| {
        state.vault["ciphers"][0]["reprompt"] = json!(1);
        state.requests.clear();
    });
    // Also if the person turned it on after they approved.
    let refused = reveal(&fake.login, sign_in, key, &fake.allowed).await;
    assert!(matches!(refused, Err(Error::Reprompt)));
    let refused = start(&fake.login, target(1, "password"), &fake.allowed).await;
    assert!(matches!(refused, Err(Error::Reprompt)));
    assert_eq!(fake.body_of("/api/auth-requests"), "");
    Ok(())
}

#[tokio::test]
async fn hides_secrets_if_the_server_does_not_say_that_they_may_be_seen() -> anyhow::Result<()> {
    let fake = Fake::new().await?;
    fake.change(|state| state.vault["ciphers"][0]["viewPassword"] = Value::Null);
    let refused = start(&fake.login, target(1, "password"), &fake.allowed).await;
    assert!(matches!(refused, Err(Error::NoSuchSecret)));
    Ok(())
}

#[tokio::test]
async fn refuses_items_that_are_gone_changed_or_not_the_right_one() -> anyhow::Result<()> {
    let fake = Fake::new().await?;
    let gone = start(&fake.login, target(4, "password"), &fake.allowed).await;
    assert!(matches!(gone, Err(Error::ItemGone)));
    let unknown = start(&fake.login, target(99, "password"), &fake.allowed).await;
    assert!(matches!(unknown, Err(Error::ItemGone)));

    let other = fake.change(|state| state.vault["ciphers"][4].to_string());
    fake.replace("/api/ciphers/", 200, other);
    let other = start(&fake.login, target(1, "password"), &fake.allowed).await;
    assert!(matches!(other, Err(Error::UnexpectedAnswer)));
    fake.change(|state| state.replaced.clear());

    let revision = "2".repeat(513);
    fake.change(|state| state.vault["ciphers"][0]["revisionDate"] = json!(revision));
    let long = Target {
        item: id(1),
        secret: "password".to_owned(),
        revision,
    };
    let long = start(&fake.login, Some(long), &fake.allowed).await;
    assert!(matches!(long, Err(Error::UnexpectedAnswer)));
    fake.change(|state| state.vault["ciphers"][0]["revisionDate"] = json!(REVISION));

    let (sign_in, key) = fake.approve(target(1, "password")).await?;
    fake.change(|state| state.vault["ciphers"][0]["revisionDate"] = json!("2026-12-21T00:00:00Z"));
    let changed = reveal(&fake.login, sign_in, key, &fake.allowed).await;
    assert!(matches!(changed, Err(Error::ItemChanged)));
    Ok(())
}

#[tokio::test]
async fn refuses_a_key_of_another_account() -> anyhow::Result<()> {
    let fake = Fake::new().await?;
    fake.change(|state| state.approved_key = Some(organization_key_bytes()));
    let refused = error(fake.reveal(target(1, "password")).await);
    assert!(matches!(
        refused,
        Some(Error::Crypto(CryptoError::WrongKey))
    ));

    fake.change(|state| state.vault["profile"]["privateKey"] = Value::Null);
    let refused = error(fake.reveal(target(1, "password")).await);
    assert!(matches!(refused, Some(Error::NoKeyPair)));
    Ok(())
}

#[tokio::test]
async fn tries_only_one_key_for_an_organization() -> anyhow::Result<()> {
    let fake = Fake::new().await?;
    fake.change(|state| {
        let organizations = &mut state.vault["profile"]["organizations"];
        let broken = json!({"id": organizations[0]["id"], "key": "4.AAAA"});
        *organizations = json!([broken, organizations[0]]);
    });
    let refused = error(fake.reveal(target(2, "password")).await);
    assert!(matches!(
        refused,
        Some(Error::Crypto(CryptoError::WrongKey))
    ));
    Ok(())
}
