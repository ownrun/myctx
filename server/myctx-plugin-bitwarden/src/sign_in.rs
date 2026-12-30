//! Asks the phone of the person for the key of the vault.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use jiff::{SignedDuration, Timestamp};
use myctx_net_guard::Host;
use myctx_plugin_api::Approval;
use myctx_secret::{SecretBytes, SecretText};
use nutype::nutype;
use rand::distr::{Alphanumeric, SampleString as _};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use tokio::task::spawn_blocking;
use uuid::Uuid;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::client::{Connection, Login, MAX_ANSWER_BYTES, Session, fetch};
use crate::crypto::{NewKeyPair, RequestKey, SymmetricKey};
use crate::error::Error;
use crate::phrase::fingerprint;
use crate::reveal::Target;

/// Both servers forget a request after this time.
const LIFETIME: SignedDuration = SignedDuration::from_mins(15);
/// The most that the server of Bitwarden takes. About 149 random bits.
const ACCESS_CODE_LENGTH: usize = 25;
/// "Unlock". With the type 0, the server of Bitwarden would let whoever has the access code sign in without the
/// master password. Vaultwarden ignores the type and always allows that.
const REQUEST_TYPE: u8 = 1;
/// More than a saved request needs, so its memory never moves and leaves a copy behind.
const SAVED_BYTES: usize = 8 * 1024;

/// Asks the server if it takes the API key, and if the email address belongs to it.
pub async fn check_login(login: &Login, allowed_private_hosts: &[Host]) -> Result<(), Error> {
    sign_in_as_owner(login, allowed_private_hosts)
        .await
        .map(|_session| ())
}

/// The API key works without the email address. With the one of somebody else, a server that does not check the device
/// would ask that person for approval.
async fn sign_in_as_owner(login: &Login, allowed_private_hosts: &[Host]) -> Result<Session, Error> {
    #[derive(Deserialize)]
    struct Owner {
        email: String,
    }

    let connection = Connection::open(&login.server, allowed_private_hosts).await?;
    let session = connection.sign_in(login).await?;
    let owner: Owner = session
        .get("/api/accounts/profile", MAX_ANSWER_BYTES)
        .await?;
    if owner.email.to_lowercase() != login.key.email {
        return Err(Error::LoginRefused);
    }
    Ok(session)
}

/// A request that waits for the person.
pub struct Started {
    pub sign_in: SignIn,
    /// Five words. The person approves only if the phone shows the same ones. Show them only to the person who is
    /// signed in, and never to an assistant: whoever asks for the approval must not be the one who says what is right.
    pub phrase: String,
    pub expires_at: Timestamp,
}

/// Asks the person to approve on their phone: one secret with a `target`, else the list of all items.
///
/// The words depend on the email address of the login. It has to come from the person: a server that chooses it can
/// find one that gives the same words for a key of its own, and read the key of the vault.
pub async fn start(
    login: &Login,
    target: Option<Target>,
    allowed_private_hosts: &[Host],
) -> Result<Started, Error> {
    #[derive(Deserialize)]
    struct Created {
        id: Uuid,
    }

    /// Not `json!`, which would leave a copy of the access code behind.
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Request<'a> {
        r#type: u8,
        email: &'a str,
        device_identifier: Uuid,
        public_key: String,
        #[serde(serialize_with = "myctx_secret::expose_in_json")]
        access_code: &'a AccessCode,
    }

    // Signing in also makes this a known device of the account. The server refuses requests from others.
    let session = sign_in_as_owner(login, allowed_private_hosts).await?;
    if let Some(target) = &target {
        // Do not ask the person for something that cannot work.
        target.fetch(&session).await?;
    }

    let keys = run_blocking(|| Ok(NewKeyPair::generate()?)).await?;
    let phrase = fingerprint(&login.key.email, &keys.public_key)?;
    let access_code = AccessCode::generate();
    let request = session
        .connection
        .post("/api/auth-requests")
        .json(&Request {
            r#type: REQUEST_TYPE,
            email: &login.key.email,
            device_identifier: login.key.device,
            public_key: BASE64.encode(&keys.public_key),
            access_code: &access_code,
        });
    let expires_at = Timestamp::now()
        .checked_add(LIFETIME)
        .unwrap_or(Timestamp::MAX);
    let created: Created = fetch(request, MAX_ANSWER_BYTES).await?;
    Ok(Started {
        sign_in: SignIn(Saved {
            server: login.server.clone(),
            email: login.key.email.clone(),
            request: created.id,
            access_code,
            private_key: keys.private_key,
            expires_at,
            target,
        }),
        phrase,
        expires_at,
    })
}

/// Whoever has it can ask the server for the answer to one request.
#[nutype(constructor(visibility = private), derive(Debug, AsRef, Deserialize))]
struct AccessCode(SecretText);

impl AccessCode {
    fn generate() -> Self {
        let code = Alphanumeric.sample_string(&mut rand::rng(), ACCESS_CODE_LENGTH);
        Self::new(code.into())
    }
}

/// A request to the phone, with the key that opens the answer. It is wiped.
///
/// It only fits the login and the target it was made for.
#[derive(Debug)]
pub struct SignIn(Saved);

/// Apart from [`SignIn`], so that only [`SignIn::to_bytes`] can write it.
#[derive(Debug, Serialize, Deserialize, ZeroizeOnDrop)]
struct Saved {
    server: String,
    email: String,
    #[zeroize(skip)]
    request: Uuid,
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    #[zeroize(skip)] // It wipes itself.
    access_code: AccessCode,
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    #[zeroize(skip)]
    private_key: RequestKey,
    #[zeroize(skip)]
    expires_at: Timestamp,
    #[zeroize(skip)]
    target: Option<Target>,
}

/// What the person answered.
#[derive(Debug)]
pub enum Answer {
    Waiting,
    /// With the key of the vault, still sealed for the [`SignIn`].
    Approved(Approval),
    /// The person said no.
    Denied,
    /// There will be no answer, and we cannot know why. Ask the person to start again. The request expired
    /// or the server does not know it any more. Vaultwarden also says this if the person said no, and if our public
    /// IP address changed.
    Gone,
}

impl SignIn {
    /// Save these bytes encrypted.
    pub fn to_bytes(&self) -> Result<SecretBytes, Error> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(SAVED_BYTES));
        serde_json::to_writer(&mut *bytes, &self.0).map_err(|_not_json| Error::InvalidSavedData)?;
        Ok(bytes.as_slice().into())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        serde_json::from_slice(bytes)
            .map(Self)
            .map_err(|_may_quote_the_key| Error::InvalidSavedData)
    }

    /// Asks once. The servers limit how often one address may ask, so wait some seconds in between.
    pub async fn poll(&self, allowed_private_hosts: &[Host]) -> Result<Answer, Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Request {
            id: Uuid,
            request_approved: Option<bool>,
            response_date: Option<IgnoredAny>,
            key: Option<Approval>,
        }

        if self.is_expired() {
            return Ok(Answer::Gone);
        }
        let connection = Connection::open(&self.0.server, allowed_private_hosts).await?;
        let path = Zeroizing::new(format!(
            "/api/auth-requests/{}/response?code={}",
            self.0.request,
            self.0.access_code.as_ref().expose()
        ));
        let request: Request = match fetch(connection.get(&path), MAX_ANSWER_BYTES).await {
            Err(Error::Status(429)) => return Ok(Answer::Waiting),
            Err(Error::Status(400 | 404)) => return Ok(Answer::Gone),
            answer => answer?,
        };
        if request.id != self.0.request {
            return Err(Error::UnexpectedAnswer);
        }
        let key = request.key.filter(|key| !key.as_ref().expose().is_empty());
        match (request.request_approved, key) {
            (Some(true), Some(key)) => Ok(Answer::Approved(key)),
            // Both servers also say `false` while they wait. Only an answer has a date.
            (Some(false) | None, _) if request.response_date.is_none() => Ok(Answer::Waiting),
            (Some(false), _) => Ok(Answer::Denied),
            _ => Err(Error::UnexpectedAnswer),
        }
    }

    pub(crate) fn target(&self) -> Option<&Target> {
        self.0.target.as_ref()
    }

    /// Signs in again to use the approval, if it is for this login.
    pub(crate) async fn open_session(
        &self,
        login: &Login,
        allowed_private_hosts: &[Host],
    ) -> Result<Session, Error> {
        if self.is_expired() {
            return Err(Error::Expired);
        }
        if (&self.0.server, &self.0.email) != (&login.server, &login.key.email) {
            return Err(Error::OtherApproval);
        }
        let connection = Connection::open(&self.0.server, allowed_private_hosts).await?;
        connection.sign_in(login).await
    }

    /// Slow. Call it outside the async runtime.
    pub(crate) fn open_key(&self, approval: &Approval) -> Result<SymmetricKey, Error> {
        let private_key = self.0.private_key.open()?;
        Ok(SymmetricKey::from_shared(
            approval.as_ref().expose(),
            &private_key,
        )?)
    }

    fn is_expired(&self) -> bool {
        Timestamp::now() >= self.0.expires_at
    }
}

pub(crate) async fn run_blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    spawn_blocking(work)
        .await
        .map_err(|_cancelled| Error::Stopped)?
}
