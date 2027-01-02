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
    requests(move |_, path, _, _| answer(path)).await
}

/// Receives the method, path, headers and whole body of each authenticated request.
pub async fn requests(
    answer: impl Fn(&str, &str, &str, &[u8]) -> (u16, Vec<u8>) + Send + Sync + 'static,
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
    answer: &(impl Fn(&str, &str, &str, &[u8]) -> (u16, Vec<u8>) + Sync),
) -> std::io::Result<()> {
    let mut request = vec![0; 8192];
    let mut size = 0;
    let end = loop {
        let read = stream.read(&mut request[size..]).await?;
        if read == 0 {
            return Ok(());
        }
        size += read;
        if let Some(at) = request[..size].windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
    };
    let (headers, rest) = request.split_at_mut(end);
    let request = String::from_utf8_lossy(headers);
    let mut words = request.split_whitespace();
    let method = words.next().unwrap_or_default();
    let path = words.next().unwrap_or("/");
    let length = request
        .lines()
        .filter_map(|line| line.split_once(": "))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, n)| n.parse::<usize>().ok())
        .unwrap_or_default();
    let mut body = rest[..size - end].to_vec();
    let received = body.len();
    body.resize(length, 0);
    stream.read_exact(&mut body[received..]).await?;
    let allowed = request
        .lines()
        .filter_map(|line| line.split_once(": "))
        .any(|(name, value)| {
            name.eq_ignore_ascii_case("authorization") && value == format!("Token {TOKEN}")
        });
    let (status, body) = if allowed {
        answer(method, path, &request, &body)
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
