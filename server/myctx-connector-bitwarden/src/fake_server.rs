//! A server with the vault `fake_server/vault.json`, which was made with Python and its `cryptography`
//! package, so our code does not only agree with itself. Every secret in it contains `SECRET`, or is the one-time
//! code of RFC 6238. The keys were made for these tests.

use std::array::from_fn;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use myctx_connector_api::{Answer, Approval, Revealed};
use myctx_types::{BitwardenClientId, BitwardenClientSecret};
use rsa::PublicKey;
use rsa::pkcs8::DecodePublicKey as _;
use serde_json::{Value, json};
use sha1::Sha1;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use crate::client::{ApiKey, Login};
use crate::error::Error;
use crate::reveal::{Target, reveal};
use crate::sign_in::{SignIn, start};

pub(crate) const REVISION: &str = "2026-12-20T10:00:00.1234567Z";
pub(crate) const DEVICE: Uuid = Uuid::from_u128(7);

/// The keys that the vault was made with.
pub(crate) fn user_key_bytes() -> [u8; 64] {
    from_fn(|at| at as u8)
}

pub(crate) fn organization_key_bytes() -> [u8; 64] {
    from_fn(|at| 64 + at as u8)
}

pub(crate) fn vault() -> anyhow::Result<Value> {
    Ok(serde_json::from_str(include_str!(
        "fake_server/vault.json"
    ))?)
}

pub(crate) fn id(number: u128) -> Uuid {
    Uuid::from_u128(0x4000_8000_0000_0000_0000 + number)
}

pub(crate) fn target(item: u128, secret: &str) -> Option<Target> {
    Some(Target {
        item: id(item),
        secret: secret.to_owned(),
        revision: REVISION.to_owned(),
    })
}

pub(crate) struct State {
    pub(crate) vault: Value,
    /// Status and body by the start of a path. They replace the normal answer.
    pub(crate) replaced: HashMap<&'static str, (u16, String)>,
    /// The body of each request by its path.
    pub(crate) requests: Vec<(String, String)>,
    /// What the phone sends, or nothing while the person did not answer.
    pub(crate) approved_key: Option<[u8; 64]>,
}

pub(crate) struct Fake {
    pub(crate) login: Login,
    pub(crate) allowed: Vec<myctx_net_guard::Host>,
    state: Arc<Mutex<State>>,
}

impl Fake {
    pub(crate) async fn new() -> anyhow::Result<Self> {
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

    pub(crate) fn change<T>(&self, change: impl FnOnce(&mut State) -> T) -> T {
        change(&mut self.state.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub(crate) fn replace(&self, path: &'static str, status: u16, body: impl Into<String>) {
        self.change(|state| state.replaced.insert(path, (status, body.into())));
    }

    pub(crate) fn body_of(&self, path: &str) -> String {
        self.change(|state| {
            let found = state.requests.iter().rfind(|(found, _)| found == path);
            found.map(|(_, body)| body.clone()).unwrap_or_default()
        })
    }

    /// Asks for the list of all items.
    pub(crate) async fn ask_for_list(&self) -> anyhow::Result<SignIn> {
        let started = start(&self.login, None, &self.allowed).await?;
        Ok(SignIn::from_bytes(started.sign_in.as_ref())?)
    }

    /// Starts, saves, lets the person approve and asks for the answer.
    pub(crate) async fn approve(
        &self,
        target: Option<Target>,
    ) -> anyhow::Result<(SignIn, Approval)> {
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

    pub(crate) async fn reveal(&self, target: Option<Target>) -> anyhow::Result<Revealed> {
        let (sign_in, key) = self.approve(target).await?;
        Ok(reveal(&self.login, sign_in, key, &self.allowed).await?)
    }
}

pub(crate) fn login(server: &str, email: &str) -> Result<Login, Error> {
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

pub(crate) fn text(revealed: Revealed) -> String {
    let secret = revealed.secret.as_ref().expose();
    match revealed.valid_until {
        None => secret.to_owned(),
        Some(_) => format!("code {}", secret.len()),
    }
}
