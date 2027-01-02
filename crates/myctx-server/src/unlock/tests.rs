use std::sync::Barrier;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::Request;
use myctx_age_keys::AgeRecipient;
use myctx_secret::SecretText;
use reqwest::{Client, StatusCode};
use rstest::rstest;
use tower::ServiceExt as _;

use super::*;

#[test]
fn server_and_worker_publish_one_complete_key() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("transport.key");
    let start = Barrier::new(2);
    let make = || -> Result<_> {
        // Both processes have already seen that the file is absent.
        start.wait();
        provision(&path)?;
        Ok(transport_identity(&path)?.recipients()?)
    };
    let (server, worker) = std::thread::scope(|scope| {
        let worker = scope.spawn(make);
        (make(), worker.join())
    });
    let public = server?;
    assert_eq!(
        public,
        worker.map_err(|_panic| anyhow::anyhow!("worker failed"))??
    );
    assert_eq!(public, transport_identity(&path)?.recipients()?);
    assert_eq!(public.len(), 1);
    assert!(public[0].is_post_quantum());
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let mode = path.metadata()?.permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640))?;
        assert!(transport_identity(&path).is_err());
    }
    Ok(())
}

#[test]
fn a_missing_key_is_replaced_but_an_invalid_one_is_not() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("transport.key");
    let error = read_identity(&path)
        .err()
        .context("created a missing key")?;
    assert!(error.to_string().contains("Start myctx once"));
    assert!(!path.exists());
    let first = transport_identity(&path)?.recipients()?;
    fs::remove_file(&path)?;
    let next = transport_identity(&path)?.recipients()?;
    assert_ne!(first, next);

    let (one, _) = new_identity()?;
    let (two, _) = new_identity()?;
    let both = format!("{}\n{}", one.as_ref().expose(), two.as_ref().expose());
    fs::write(&path, both)?;
    assert!(transport_identity(&path).is_err());

    fs::write(&path, "DEMO-unreadable")?;
    let error = transport_identity(&path)
        .err()
        .context("accepted invalid file")?;
    assert!(!format!("{error:#}").contains("DEMO"));
    assert_eq!(fs::read_to_string(path)?, "DEMO-unreadable");
    Ok(())
}

fn settings(path: &Path, public: SocketAddr, recipient: &AgeRecipient) -> Result<StartupSettings> {
    settings_with_list(
        path,
        public,
        recipient,
        r#"server.db_url = "postgresql://myctx_runtime:DEMO@db.example.com/context""#,
    )
}

fn settings_with_list(
    path: &Path,
    public: SocketAddr,
    recipient: &AgeRecipient,
    text: &str,
) -> Result<StartupSettings> {
    let list = age::encrypt_and_armor(&recipient.to_age()?, text.as_bytes())?;
    StartupSettings::from_toml(&format!(
        r#"
[server]
public_base_url = "https://ctx.example.com"
bind_addr = "{public}"
db_url = {{ encrypted = true }}

[auth.provider]
id = "rauthy"
issuer = "https://auth.example.com"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read"]
required_scopes = ["context:read"]

[secrets]
transport_key_file = {path:?}
unlock_listen = "127.0.0.1:8091"
encrypted = """
{list}"""
"#
    ))
}

fn client() -> Result<Client> {
    Ok(Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()?)
}

fn encrypt(recipient: &AgeRecipient, secret: &SecretText) -> Result<String> {
    let recipient = recipient.to_age()?;
    Ok(secret.expose_to(|text| age::encrypt_and_armor(&recipient, text.as_bytes()))?)
}

#[tokio::test]
async fn only_the_first_valid_submission_starts_the_server() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("transport.key");
    let private = TcpListener::bind("127.0.0.1:0").await?;
    let public = TcpListener::bind("127.0.0.1:0").await?;
    let address = private.local_addr()?;
    let probes = public.local_addr()?;
    let (main, recipient) = new_identity()?;
    let settings = settings(&path, probes, &recipient)?;
    let client = client()?;
    let status = format!("http://{address}/status");
    let unlock = format!("http://{address}/unlock");
    let exercise = async {
        assert_eq!(client.get(&status).send().await?.text().await?, "waiting");
        let health = client
            .get(format!("http://{probes}/healthz"))
            .send()
            .await?;
        assert_eq!(health.status(), StatusCode::OK);
        let ready = client.get(format!("http://{probes}/readyz")).send().await?;
        assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            ready.json::<serde_json::Value>().await?["status"],
            "waiting_for_key"
        );
        let lookup = client
            .get(format!("http://{address}/transport-key"))
            .send()
            .await?;
        assert_eq!(lookup.status(), StatusCode::NOT_FOUND);

        let transport = read_identity(&path)?
            .recipients()?
            .pop()
            .context("public key")?;
        let (wrong_key, other_server) = new_identity()?;
        for (body, hint) in [
            (main.as_ref().expose().to_owned(), "armored age text"),
            (encrypt(&other_server, main.as_ref())?, "transport-key"),
            (
                encrypt(&transport, wrong_key.as_ref())?,
                "main key cannot open",
            ),
        ] {
            let reply = client.post(&unlock).body(body).send().await?;
            assert_eq!(reply.status(), StatusCode::BAD_REQUEST);
            let reason = reply.text().await?;
            assert!(reason.contains(hint));
            assert!(!reason.contains("AGE-") && !reason.contains("DEMO"));
            assert_eq!(client.get(&status).send().await?.text().await?, "waiting");
        }
        let oversized =
            age::encrypt_and_armor(&transport.to_age()?, &vec![b'x'; MAX_SECRET_FILE_BYTES + 1])?;
        let reply = client.post(&unlock).body(oversized).send().await?;
        assert_eq!(reply.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let body = encrypt(&transport, main.as_ref())?;
        let first = client.post(&unlock).body(body.clone()).send();
        let second = client.post(&unlock).body(body).send();
        let (first, second) = tokio::try_join!(first, second)?;
        let (accepted, conflict) = if first.status() == StatusCode::OK {
            (first, second)
        } else {
            (second, first)
        };
        assert_eq!(accepted.status(), StatusCode::OK);
        assert_eq!(accepted.text().await?, "accepted");
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
        assert_eq!(client.get(&status).send().await?.text().await?, "running");
        anyhow::Ok(())
    };
    let ((config, mut guard), ()) =
        tokio::try_join!(wait_on(settings, private, Some(public)), exercise)?;
    assert!(
        config
            .server
            .db_url
            .context("missing database URL")?
            .expose()
            .contains("DEMO")
    );
    assert!(TcpListener::bind(probes).await.is_err());
    let health = client
        .get(format!("http://{probes}/healthz"))
        .send()
        .await?;
    assert_eq!(health.status(), StatusCode::OK);
    let ready = client.get(format!("http://{probes}/readyz")).send().await?;
    assert_eq!(ready.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        ready.json::<serde_json::Value>().await?["status"],
        "not_ready"
    );

    let application = guard.take_public().await?;
    assert_eq!(application.local_addr()?, probes);
    assert!(guard.take_public().await.is_err());
    assert!(TcpListener::bind(address).await.is_err());
    let listener = guard.private.abort_handle();
    drop(guard);
    tokio::time::timeout(Duration::from_secs(5), async {
        while !listener.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    let _restart = TcpListener::bind(address).await?;
    Ok(())
}

#[tokio::test]
async fn a_worker_cannot_take_the_public_address() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("transport.key");
    let (_, recipient) = new_identity()?;
    let public = TcpListener::bind("127.0.0.1:0").await?;
    let address = public.local_addr()?;
    let settings = settings(&path, address, &recipient)?;
    let error = wait(settings, address, false)
        .await
        .err()
        .context("accepted public address")?;
    assert!(error.to_string().contains("server.bind_addr"));
    assert!(!path.exists());
    Ok(())
}

#[tokio::test]
async fn cancelling_a_waiting_worker_releases_its_port() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("transport.key");
    let private = TcpListener::bind("127.0.0.1:0").await?;
    let address = private.local_addr()?;
    let public = TcpListener::bind("127.0.0.1:0").await?;
    let (_, recipient) = new_identity()?;
    let settings = settings(&path, public.local_addr()?, &recipient)?;
    let status = client()?.get(format!("http://{address}/status"));
    tokio::select! {
        result = wait_on(settings, private, None) => {
            result?;
            anyhow::bail!("started without the main key")
        }
        response = status.send() => {
            assert_eq!(response?.text().await?, "waiting");
        }
    }
    let _restart = TcpListener::bind(address).await?;
    Ok(())
}

#[rstest]
#[case("DEMO = [", "TOML")]
#[case("DEMO = 'private'", "missing")]
#[case("server.db_url = 'private'\nDEMO = 'extra'", "without a matching mark")]
#[case("server.db_url = ' DEMO'", "doctor --key-file")]
#[tokio::test]
async fn a_bad_list_gets_a_reason_without_the_contents(
    #[case] text: &str,
    #[case] hint: &str,
) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("transport.key");
    let (main, recipient) = new_identity()?;
    let settings = settings_with_list(&path, "127.0.0.1:8090".parse()?, &recipient, text)?;
    let identity = transport_identity(&path)?;
    let public = identity.recipients()?.pop().context("public key")?;
    let body = encrypt(&public, main.as_ref())?;
    let request = Request::post("/unlock").body(Body::from(body))?;
    let (send, attempts) = mpsc::channel(1);
    let routes = myctx_web_server::unlock::router(send, 2 * MAX_SECRET_FILE_BYTES);
    tokio::select! {
        result = open_settings(settings, identity, attempts) => {
            result?;
            anyhow::bail!("accepted the wrong list")
        }
        response = routes.clone().oneshot(request) => {
            let response = response?;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = to_bytes(response.into_body(), 512).await?;
            let reason = std::str::from_utf8(&body)?;
            assert!(reason.contains(hint) && reason.contains("restart myctx"));
            assert!(!reason.contains("DEMO") && !reason.contains("private"));
        }
    }
    Ok(())
}

#[tokio::test]
async fn the_unlock_address_needs_a_known_port() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("transport.key");
    let (_, recipient) = new_identity()?;
    let settings = settings(&path, "127.0.0.1:8090".parse()?, &recipient)?;
    let attempt = wait(settings, "127.0.0.1:0".parse()?, true);
    let error = tokio::time::timeout(Duration::from_secs(5), attempt)
        .await?
        .err()
        .context("accepted an unknown port")?;
    assert!(error.to_string().contains("nonzero port"));
    assert!(!path.exists());
    Ok(())
}

#[tokio::test]
async fn a_disconnected_sender_cannot_win_the_race() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("transport.key");
    let (main, recipient) = new_identity()?;
    let settings = settings(&path, "127.0.0.1:8090".parse()?, &recipient)?;
    let identity = transport_identity(&path)?;
    let public = identity.recipients()?.pop().context("public key")?;
    let ciphertext = SecretText::from(encrypt(&public, main.as_ref())?);
    let (send, attempts) = mpsc::channel(2);
    let (first, gone) = tokio::sync::oneshot::channel();
    let (second, reply) = tokio::sync::oneshot::channel();
    send.send(Attempt {
        ciphertext: ciphertext.clone(),
        reply: first,
    })
    .await?;
    drop(gone);
    send.send(Attempt {
        ciphertext,
        reply: second,
    })
    .await?;
    drop(send);
    open_settings(settings, identity, attempts).await?;
    assert!(matches!(reply.await?, Answer::Accepted));
    Ok(())
}
