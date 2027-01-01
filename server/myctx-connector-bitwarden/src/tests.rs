//! The whole way against a fake server. Its vault, `tests/vault.json`, was made with Python and its `cryptography`
//! package, so our code does not only agree with itself. Every secret in it contains `SECRET`, or is the one-time
//! code of RFC 6238. The keys were made for these tests.

use std::array::from_fn;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use myctx_connector_api::{
    Answer, Approval, PasswordItem, PasswordItemKind, PasswordList, Revealed,
};
use myctx_types::{BitwardenClientId, BitwardenClientSecret};
use rsa::PublicKey;
use rsa::pkcs8::DecodePublicKey as _;
use rstest::rstest;
use serde_json::{Value, json};
use sha1::Sha1;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use crate::client::{ApiKey, Login};
use crate::crypto::CryptoError;
use crate::error::Error;
use crate::items::list_items;
use crate::phrase::fingerprint;
use crate::reveal::{Target, reveal};
use crate::sign_in::{SignIn, check_login, start};

const REVISION: &str = "2026-12-20T10:00:00.1234567Z";
const DEVICE: Uuid = Uuid::from_u128(7);

/// The keys that the vault was made with.
pub(crate) fn user_key_bytes() -> [u8; 64] {
    from_fn(|at| at as u8)
}

pub(crate) fn organization_key_bytes() -> [u8; 64] {
    from_fn(|at| 64 + at as u8)
}

pub(crate) fn vault() -> anyhow::Result<Value> {
    Ok(serde_json::from_str(include_str!("tests/vault.json"))?)
}

fn id(number: u128) -> Uuid {
    Uuid::from_u128(0x4000_8000_0000_0000_0000 + number)
}

fn target(item: u128, secret: &str) -> Option<Target> {
    Some(Target {
        item: id(item),
        secret: secret.to_owned(),
        revision: REVISION.to_owned(),
    })
}

struct State {
    vault: Value,
    /// Status and body by the start of a path. They replace the normal answer.
    replaced: HashMap<&'static str, (u16, String)>,
    /// The body of each request by its path.
    requests: Vec<(String, String)>,
    /// What the phone sends, or nothing while the person did not answer.
    approved_key: Option<[u8; 64]>,
}

struct Fake {
    login: Login,
    allowed: Vec<myctx_net_guard::Host>,
    state: Arc<Mutex<State>>,
}

impl Fake {
    async fn new() -> anyhow::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let server = format!("http://{}", listener.local_addr()?);
        let state = Arc::new(Mutex::new(State {
            vault: vault()?,
            replaced: HashMap::new(),
            requests: Vec::new(),
            approved_key: None,
        }));
        let shared = Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, Arc::clone(&shared)));
            }
        });
        Ok(Self {
            login: login(&server, "alice@example.com")?,
            allowed: vec!["127.0.0.1".parse()?],
            state,
        })
    }

    fn change<T>(&self, change: impl FnOnce(&mut State) -> T) -> T {
        change(&mut self.state.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn replace(&self, path: &'static str, status: u16, body: impl Into<String>) {
        self.change(|state| state.replaced.insert(path, (status, body.into())));
    }

    fn body_of(&self, path: &str) -> String {
        self.change(|state| {
            let found = state.requests.iter().rfind(|(found, _)| found == path);
            found.map(|(_, body)| body.clone()).unwrap_or_default()
        })
    }

    /// Asks for the list of all items.
    async fn ask_for_list(&self) -> anyhow::Result<SignIn> {
        let started = start(&self.login, None, &self.allowed).await?;
        Ok(SignIn::from_bytes(started.sign_in.as_ref())?)
    }

    /// Starts, saves, lets the person approve and asks for the answer.
    async fn approve(&self, target: Option<Target>) -> anyhow::Result<(SignIn, Approval)> {
        let started = start(&self.login, target, &self.allowed).await?;
        let sign_in = SignIn::from_bytes(started.sign_in.as_ref())?;
        self.change(|state| {
            state
                .approved_key
                .get_or_insert(user_key_bytes())
                .to_owned()
        });
        match sign_in.poll(&self.allowed).await? {
            Answer::Approved(key) => Ok((sign_in, key)),
            _ => anyhow::bail!("not approved"),
        }
    }

    async fn reveal(&self, target: Option<Target>) -> anyhow::Result<Revealed> {
        let (sign_in, key) = self.approve(target).await?;
        Ok(reveal(&self.login, sign_in, key, &self.allowed).await?)
    }
}

fn login(server: &str, email: &str) -> Result<Login, Error> {
    let key = ApiKey {
        email: email.to_owned(),
        client_id: BitwardenClientId::new(format!("user.{}", id(1)).into()),
        client_secret: BitwardenClientSecret::new("API+KEY&".into()),
        device: DEVICE,
    };
    Login::new(server, key)
}

async fn serve(mut stream: TcpStream, state: Arc<Mutex<State>>) -> anyhow::Result<()> {
    let mut request = Vec::new();
    let mut buffer = [0; 4096];
    let (head, body) = loop {
        let read = stream.read(&mut buffer).await?;
        anyhow::ensure!(read > 0, "the client went away");
        request.extend_from_slice(&buffer[..read]);
        let text = String::from_utf8_lossy(&request).into_owned();
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            continue;
        };
        let length = head.lines().find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length: ")?
                .parse()
                .ok()
        });
        if body.len() >= length.unwrap_or(0) {
            break (head.to_owned(), body.to_owned());
        }
    };
    let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
    let (status, answer) = answer(
        &mut state.lock().unwrap_or_else(PoisonError::into_inner),
        &head,
        &path,
        &body,
    );
    let head = format!(
        "HTTP/1.1 {status} Test\r\nlocation: https://example.com/\r\nconnection: close\r\ncontent-length: {}\r\n\r\n",
        answer.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(answer.as_bytes()).await?;
    Ok(())
}

fn answer(state: &mut State, head: &str, path: &str, body: &str) -> (u16, String) {
    state.requests.push((path.to_owned(), body.to_owned()));
    let replaced = state
        .replaced
        .iter()
        .find(|(start, _)| path.starts_with(*start));
    if let Some((_, answer)) = replaced {
        return answer.clone();
    }
    let head = head.to_ascii_lowercase();
    if !head.contains("\r\ndevice-type: 8") {
        return (400, "no device type".into());
    }
    if !head.contains("\r\nbitwarden-client-version: 2026.10.0") {
        return (400, json!({"error": "version_header_missing"}).to_string());
    }
    let is_open = path == "/identity/connect/token" || path.starts_with("/api/auth-requests");
    if !is_open && !head.contains("\r\nauthorization: bearer test-token") {
        return (401, String::new());
    }
    let found = match path {
        "/identity/connect/token" => json!({"access_token": "test-token", "token_type": "Bearer"}),
        "/api/auth-requests" => {
            let asked: Value = serde_json::from_str(body).unwrap_or_default();
            // Both servers only take the email address of the account, and a device that signed in to it.
            let device = asked["deviceIdentifier"].as_str().unwrap_or_default();
            let is_known = !device.is_empty()
                && state
                    .requests
                    .iter()
                    .any(|(path, form)| path == "/identity/connect/token" && form.contains(device));
            if asked["email"] != state.vault["profile"]["email"] || !is_known {
                return (400, String::new());
            }
            json!({"id": id(900), "requestApproved": false})
        }
        "/api/sync?excludeDomains=true" => state.vault.clone(),
        "/api/accounts/profile" => state.vault["profile"].clone(),
        _ => match path.strip_prefix("/api/ciphers/") {
            Some(item) => {
                let items = state.vault["ciphers"].as_array();
                let found = items
                    .into_iter()
                    .flatten()
                    .find(|found| found["id"] == item);
                return found.map_or((404, String::new()), |item| (200, item.to_string()));
            }
            None => return phone_answer(state, path),
        },
    };
    (200, found.to_string())
}

fn phone_answer(state: &State, path: &str) -> (u16, String) {
    let asked = state
        .requests
        .iter()
        .rfind(|(path, _)| path == "/api/auth-requests");
    let asked: Value = asked
        .and_then(|(_, body)| serde_json::from_str(body).ok())
        .unwrap_or_default();
    let code = asked["accessCode"].as_str().unwrap_or_default();
    if path != format!("/api/auth-requests/{}/response?code={code}", id(900)) {
        return (404, String::new());
    }
    let answer = match state.approved_key {
        None => json!({"id": id(900), "requestApproved": false, "responseDate": null, "key": null}),
        Some(key) => {
            let public_key = asked["publicKey"].as_str().unwrap_or_default();
            let sealed = BASE64
                .decode(public_key)
                .ok()
                .and_then(|der| PublicKey::from_public_key_der(&der).ok())
                .and_then(|public_key| public_key.oaep_encrypt::<Sha1>(&key).ok())
                .map(|sealed| format!("4.{}", BASE64.encode(sealed)));
            json!({"id": id(900), "requestApproved": true, "responseDate": REVISION, "key": sealed})
        }
    };
    (200, answer.to_string())
}

fn text(revealed: Revealed) -> String {
    let secret = revealed.secret.as_ref().expose();
    match revealed.valid_until {
        None => secret.to_owned(),
        Some(_) => format!("code {}", secret.len()),
    }
}

fn error<T>(result: anyhow::Result<T>) -> Option<Error> {
    result.err()?.downcast().ok()
}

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
async fn an_approval_fits_only_its_purpose_and_login() -> anyhow::Result<()> {
    let fake = Fake::new().await?;
    let (sign_in, key) = fake.approve(target(1, "password")).await?;
    let copy = SignIn::from_bytes(&sign_in.to_bytes()?)?;
    let list = list_items(&fake.login, sign_in, key, &fake.allowed).await;
    assert!(matches!(list, Err(Error::OtherApproval)));

    let Answer::Approved(key) = copy.poll(&fake.allowed).await? else {
        anyhow::bail!("not approved");
    };
    let bob = login(&fake.login.server, "bob@example.com")?;
    let other = reveal(&bob, copy, key, &fake.allowed).await;
    assert!(matches!(other, Err(Error::OtherApproval)));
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
async fn understands_waiting_denied_and_gone() -> anyhow::Result<()> {
    const PATH: &str = "/api/auth-requests/";
    let fake = Fake::new().await?;
    let sign_in = fake.ask_for_list().await?;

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
    let sign_in = fake.ask_for_list().await?;
    fake.replace("/api/auth-requests/", 200, answer.to_string());
    let refused = sign_in.poll(&fake.allowed).await;
    assert!(matches!(refused, Err(Error::UnexpectedAnswer)));
    Ok(())
}

#[tokio::test]
async fn errors_do_not_quote_secrets() -> anyhow::Result<()> {
    let fake = Fake::new().await?;
    let sign_in = fake.ask_for_list().await?;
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
    let bob = login(&fake.login.server, "bob@example.com")?;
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
