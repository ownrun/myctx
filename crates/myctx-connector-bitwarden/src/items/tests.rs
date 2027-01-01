use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use myctx_connector_api::Answer;
use serde_json::json;

use super::*;
use crate::fake_server::{DEVICE, Fake, REVISION, id, target, text, user_key_bytes};
use crate::phrase::fingerprint;
use crate::sign_in::start;

#[tokio::test]
async fn lists_items_without_secrets_after_the_person_approved() -> anyhow::Result<()> {
    let fake = Fake::new().await?;
    fake.change(|state| {
        let uris = &mut state.vault["ciphers"][1]["login"]["uris"];
        *uris = json!([uris[0], {"uri": uris[0]["uri"], "match": 4}, {"uri": ""}, {"uri": null}]);
        state.vault["ciphers"][0]["reprompt"] = json!(1);
    });
    let started = start(&fake.login, None, &fake.allowed).await?;

    let form = fake.body_of("/identity/connect/token");
    // The server of Bitwarden does not know `device_identifier`.
    [
        "client_secret=API%2BKEY%26",
        "deviceType=8",
        "deviceName=myctx",
        "scope=api",
    ]
    .into_iter()
    .chain([format!("deviceIdentifier={DEVICE}").as_str()])
    .for_each(|part| assert!(form.contains(part), "{part}"));
    let asked: Value = serde_json::from_str(&fake.body_of("/api/auth-requests"))?;
    assert_eq!(asked["type"], 1);
    assert_eq!(asked["email"], "alice@example.com");
    assert_eq!(asked["deviceIdentifier"], DEVICE.to_string());
    let code = asked["accessCode"].as_str().unwrap_or_default();
    assert!(code.len() == 25 && code.chars().all(|c| c.is_ascii_alphanumeric()));
    let public_key = BASE64.decode(asked["publicKey"].as_str().unwrap_or_default())?;
    assert_eq!(
        started.words,
        fingerprint("alice@example.com", &public_key)?
    );

    let sign_in = SignIn::from_bytes(started.sign_in.as_ref())?;
    assert!(matches!(
        sign_in.poll(&fake.allowed).await?,
        Answer::Waiting
    ));
    fake.change(|state| state.approved_key = Some(user_key_bytes()));
    let Answer::Approved(key) = sign_in.poll(&fake.allowed).await? else {
        anyhow::bail!("not approved");
    };
    let list = list_items(&fake.login, sign_in, key, &fake.allowed).await?;

    let bytes = list.to_bytes()?;
    let saved = String::from_utf8_lossy(bytes.expose());
    ["SECRET", "otpauth", "GEZDGNBV", "bob:"]
        .into_iter()
        .for_each(|secret| assert!(!saved.contains(secret), "{secret} in {saved}"));

    let list = PasswordList::from_bytes(&bytes)?;
    // The new format, an organization without a usable key, another key and an SSH key. Not the deleted one.
    assert_eq!(list.unreadable, 4);
    let names: Vec<_> = list
        .items
        .iter()
        .map(|item| (item.kind, item.name.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            (PasswordItemKind::Login, "Example shop"),
            (PasswordItemKind::Login, "Team database"),
            (PasswordItemKind::Login, "Hidden login"),
            (PasswordItemKind::Card, "Card"),
            (PasswordItemKind::Identity, "Passport"),
            (PasswordItemKind::Note, "Alarm"),
        ]
    );
    let secrets = |item: &PasswordItem| -> Vec<_> {
        let keys = item.secrets.iter().map(|secret| secret.key.clone());
        keys.collect()
    };
    let shop = &list.items[0];
    assert_eq!(shop.id, id(1));
    assert_eq!(shop.revision, REVISION);
    assert_eq!(shop.username.as_deref(), Some("alice"));
    assert_eq!(shop.folder.as_deref(), Some("Shopping"));
    assert!(shop.reprompt);
    assert_eq!(shop.websites, ["https://login.shop.example.com"]);
    assert_eq!(
        secrets(shop),
        [
            "password", "totp", "notes", "custom.1", "custom.2", "custom.4"
        ]
    );
    let labels: Vec<_> = shop
        .secrets
        .iter()
        .filter_map(|secret| secret.label.as_deref())
        .collect();
    assert_eq!(labels, ["PIN", "PIN#2", "PIN"]);

    let team = &list.items[1];
    assert_eq!(team.username.as_deref(), Some("db-admin"));
    assert_eq!(team.collections, ["Operations"]);
    // The regular expression could show a wrong host, so it is left out.
    assert_eq!(team.websites, ["https://db.example.com:8443"]);
    assert!(secrets(&list.items[2]).is_empty());
    assert_eq!(
        secrets(&list.items[3]),
        [
            "card.cardholderName",
            "card.number",
            "card.expMonth",
            "card.code"
        ]
    );
    assert_eq!(
        secrets(&list.items[4]),
        ["identity.firstName", "identity.passportNumber"]
    );
    Ok(())
}

#[tokio::test]
async fn opens_only_the_keys_of_organizations_that_it_needs() -> anyhow::Result<()> {
    let fake = Fake::new().await?;
    fake.change(|state| {
        let organizations = &mut state.vault["profile"]["organizations"];
        let own = organizations[0].take();
        let other = |number: u128| json!({"id": id(1000 + number), "key": "4.AAAA"});
        *organizations = (0..200).map(other).chain([own]).collect();
    });
    let secret = fake.reveal(target(2, "password")).await?;
    assert_eq!(text(secret), "SECRET team");

    let (sign_in, key) = fake.approve(None).await?;
    let list = list_items(&fake.login, sign_in, key, &fake.allowed).await?;
    let names: Vec<_> = list.items.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(names, ["Example shop", "Card", "Passport", "Alarm"]);
    assert_eq!(list.unreadable, 6);
    Ok(())
}

#[tokio::test]
async fn refuses_a_vault_with_too_many_items() -> anyhow::Result<()> {
    let fake = Fake::new().await?;
    let (sign_in, key) = fake.approve(None).await?;
    let item = json!({"id": id(1), "type": 1, "revisionDate": REVISION});
    fake.change(|state| state.vault["ciphers"] = json!(vec![item; 20_001]));
    let refused = list_items(&fake.login, sign_in, key, &fake.allowed).await;
    assert!(matches!(refused, Err(Error::TooManyItems(20_000))));
    Ok(())
}
