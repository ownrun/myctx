use std::sync::Arc;

use myctx_types::{PaperlessLogin, PaperlessToken};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::server::Server;

pub const TOKEN: &str = "example-token";

pub fn login(token: &str) -> PaperlessLogin {
    PaperlessLogin {
        api_token: PaperlessToken::new(token.into()),
    }
}

/// See [`address_of`].
pub async fn connect(
    answer: impl Fn(&str) -> (u16, Vec<u8>) + Send + Sync + 'static,
) -> anyhow::Result<Server> {
    let base_url = address_of(answer).await?;
    Ok(Server::connect(&base_url, &login(TOKEN), &["127.0.0.1".parse()?]).await?)
}

/// The address of a new server. `answer` gets the path of a request and gives a status and a body. Without [`TOKEN`]
/// the server answers with 401.
pub async fn address_of(
    answer: impl Fn(&str) -> (u16, Vec<u8>) + Send + Sync + 'static,
) -> anyhow::Result<String> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = format!("http://{}", listener.local_addr()?);
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let answer = answer.clone();
            tokio::spawn(async move {
                if let Err(error) = respond(stream, answer.as_ref()).await {
                    tracing::debug!(%error, "the fake server could not answer");
                }
            });
        }
    });
    Ok(address)
}

async fn respond(
    mut stream: TcpStream,
    answer: &(impl Fn(&str) -> (u16, Vec<u8>) + Sync),
) -> std::io::Result<()> {
    let mut request = vec![0; 8192];
    let size = stream.read(&mut request).await?;
    let request = String::from_utf8_lossy(&request[..size]);
    let path = request.split_whitespace().nth(1).unwrap_or("/");
    let allowed = request
        .lines()
        .filter_map(|line| line.split_once(": "))
        .any(|(name, value)| {
            name.eq_ignore_ascii_case("authorization") && value == format!("Token {TOKEN}")
        });
    let (status, body) = if allowed {
        answer(path)
    } else {
        (401, Vec::new())
    };
    let head = format!(
        "HTTP/1.1 {status} Status\r\nLocation: /elsewhere\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&body).await
}
