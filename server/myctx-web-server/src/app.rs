//! Every address of the server, each group with its own limits.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use myctx_database::Database;
use myctx_transfers::FileTransfers;
use tower::Service;
use tower::limit::ConcurrencyLimitLayer;
use tower_http::timeout::TimeoutLayer;

use crate::auth::oauth::{self, SignInState};
use crate::http::limited;
use crate::options::HttpOptions;
use crate::transfers::links;
use crate::{ConsoleState, WebServer, console, health, icons, log, mcp};

/// Put all addresses of the server together:
/// - `/.well-known/oauth-protected-resource{,/mcp}` (permissive CORS), `/oauth/callback`, and `/oauth/backchannel-logout/{provider_id}`
/// - `/invite/{token}` and `POST /invite/accept`
/// - `/mcp` for assistants
/// - `/f/raw`, `/u/{tok}`, `/u/{tok}/raw` and the parts of large uploads, for programs and people with a link
/// - `/healthz` and `/readyz`
/// - the icons
/// - the console: its files, `/login` and `/api/*`, also when connected accounts are off
pub fn router<M>(web: WebServer<M>) -> Result<Router>
where
    M: Service<Request<Body>, Error = Infallible> + Clone + Send + Sync + 'static,
    M::Response: IntoResponse,
    M::Future: Send + 'static,
{
    let WebServer {
        options,
        search,
        database,
        connections,
        oauth,
        transfers,
        connected_accounts,
        mcp,
        ready,
    } = web;
    let sign_in = SignInState {
        options: options.clone(),
        oauth: oauth.clone(),
    };
    let console = Arc::new(ConsoleState {
        options: options.clone(),
        search,
        database: database.clone(),
        connections,
        oauth,
        connected_accounts,
        transfers: transfers.clone(),
    });
    let routes = Router::new()
        .merge(sign_in_routes(sign_in.clone()))
        .merge(mcp::router(sign_in, mcp)?)
        .merge(link_routes(transfers, database, &options))
        .merge(health::router(ready))
        .merge(icons::router())
        .merge(console::router(console));
    Ok(log::logged(routes))
}

fn sign_in_routes(state: SignInState) -> Router {
    let timeout = Duration::from_secs(30);
    let oauth_routes = with_limits(
        oauth::router(state.clone())
            .layer(middleware::from_fn(well_known_cors_middleware))
            .layer(DefaultBodyLimit::max(16 * 1024)),
        8,
        timeout,
    );
    let invite_routes = with_limits(
        oauth::invite_router(state).layer(DefaultBodyLimit::max(4 * 1024)),
        8,
        timeout,
    );
    oauth_routes.merge(invite_routes)
}

/// An upload gets at least 360s, so that a slow connection can send 16 to 64 MiB, as in the console.
///
/// All uploads through links share their slots, at most half as many as there are transfers. So slow ones cannot keep
/// everybody else from opening a page or getting a file, unless there is only one transfer.
fn link_routes(transfers: Arc<FileTransfers>, database: Database, options: &HttpOptions) -> Router {
    let timeout = options.file_request_timeout;
    let upload_slots = (transfers.options().max_concurrent_transfers / 2).clamp(1, 16);
    let (standard, uploads) = links::split_routers(transfers, database, &options.public_base_url);
    with_limits(standard, 16, timeout).merge(limited(
        uploads,
        upload_slots,
        timeout.max(Duration::from_secs(360)),
    ))
}

/// Unlike [`limited`], each address has its own slots.
fn with_limits(routes: Router, slots: usize, timeout: Duration) -> Router {
    routes
        .layer(ConcurrencyLimitLayer::new(slots))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            timeout,
        ))
}

async fn well_known_cors_middleware(req: Request, next: Next) -> Response {
    let is_well_known = req.uri().path().starts_with("/.well-known/");
    if !is_well_known {
        return next.run(req).await;
    }

    let mut resp = if req.method() == Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };

    let headers = resp.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "Authorization, Content-Type, MCP-Protocol-Version, Mcp-Method, Mcp-Name",
        ),
    );
    resp
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;
    use myctx_sealing::Keys;
    use myctx_transfers::FileStore;
    use tokio::net::TcpListener;
    use tower::ServiceExt as _;

    use super::*;
    use crate::test_support::{lazy_pools, local_files, test_file_options, test_state};

    const SHORT: Duration = Duration::from_millis(100);
    const BASE: &str = "https://ctx.example.com";
    /// Only its form is right. The server asks the database whether it knows it.
    const TOKEN: &str = "0123456789012345678901234567890123456789012";

    /// Links of a server that has two transfers at once, so uploads have one. The database never answers.
    async fn links() -> Result<(Router, TcpListener)> {
        let database = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("postgres://myctx_mcp:pw@{}/context", database.local_addr()?);
        let pools = lazy_pools(&url)?;
        let records = Database::new(pools.clone(), Keys::default(), 3);
        let mut files = test_file_options();
        files.max_concurrent_transfers = 2;
        let transfers = FileTransfers::new(
            Arc::new(files),
            records.clone(),
            pools,
            Keys::default(),
            FileStore::new(local_files()?.blobs),
        );
        let mut state = test_state()?;
        let options = Arc::make_mut(&mut state.options);
        options.public_base_url = BASE.to_owned();
        options.file_request_timeout = SHORT;
        let links = link_routes(Arc::new(transfers), records, options);
        Ok((links, database))
    }

    fn request(method: &str, uri: &str, headers: &[(&str, &str)]) -> Result<Request> {
        let request = Request::builder().method(method).uri(uri);
        headers
            .iter()
            .fold(request, |request, (name, value)| {
                request.header(*name, *value)
            })
            .body(Body::from("x"))
            .context("a wrong request")
    }

    /// The wait is long, because a test machine can be busy.
    async fn status(app: &Router, request: Request) -> Result<StatusCode> {
        let answer = app.clone().oneshot(request);
        Ok(tokio::time::timeout(Duration::from_secs(10), answer)
            .await
            .context("no answer")??
            .status())
    }

    /// Whether there is no answer for much longer than `SHORT`.
    async fn still_runs(answer: impl Future) -> bool {
        tokio::time::timeout(SHORT * 5, answer).await.is_err()
    }

    #[tokio::test]
    async fn only_the_bytes_of_a_link_get_more_time() -> Result<()> {
        let page = format!("/u/{TOKEN}");
        let raw = format!("/u/{TOKEN}/raw");
        let part = format!("/u/{TOKEN}/multipart/{}/parts/1", uuid::Uuid::now_v7());
        let bearer = format!("Bearer {TOKEN}");
        let form = [
            ("origin", BASE),
            ("content-type", "multipart/form-data; boundary=b"),
        ];

        let (app, _database) = links().await?;
        for (uri, headers) in [
            (page.as_str(), &[][..]),
            ("/f/raw", &[("authorization", bearer.as_str())]),
        ] {
            let found = status(&app, request("GET", uri, headers)?).await?;
            assert_eq!(found, StatusCode::REQUEST_TIMEOUT, "GET {uri}");
        }
        for (method, uri, headers) in [
            ("POST", page.as_str(), &form[..]),
            ("PUT", raw.as_str(), &[("x-filename", "a.txt")]),
            ("PUT", part.as_str(), &[]),
        ] {
            let (app, _database) = links().await?;
            let upload = app.oneshot(request(method, uri, headers)?);
            assert!(still_runs(upload).await, "{method} {uri}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn slow_uploads_leave_pages_and_downloads_alone() -> Result<()> {
        let (app, _database) = links().await?;
        let page = format!("/u/{TOKEN}");
        let raw = format!("/u/{TOKEN}/raw");
        let part = format!("/u/{TOKEN}/multipart/no-id/parts/1");
        // Each is wrong and refused at once, but only if a slot is free.
        let uploads = [
            ("POST", page.as_str(), StatusCode::FORBIDDEN),
            ("PUT", raw.as_str(), StatusCode::BAD_REQUEST),
            ("PUT", part.as_str(), StatusCode::BAD_REQUEST),
        ];
        for (method, uri, expected) in uploads {
            let found = status(&app, request(method, uri, &[])?).await?;
            assert_eq!(found, expected, "{method} {uri}");
        }

        let slow = request("PUT", &raw, &[("x-filename", "a.txt")])?;
        let mut slow = std::pin::pin!(app.clone().oneshot(slow));
        assert!(still_runs(&mut slow).await, "it has the slot");
        for (method, uri, _) in uploads {
            let upload = app.clone().oneshot(request(method, uri, &[])?);
            assert!(still_runs(upload).await, "{method} {uri} has no slot");
        }

        // Nothing needs the database here: the page has no such link, and the download has no token.
        for (uri, expected) in [
            ("/u/unknown", StatusCode::NOT_FOUND),
            ("/f/raw", StatusCode::FORBIDDEN),
        ] {
            let found = status(&app, request("GET", uri, &[])?).await?;
            assert_eq!(found, expected, "GET {uri}");
        }
        Ok(())
    }
}
