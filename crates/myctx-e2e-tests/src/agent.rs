//! An MCP client, and the person who signs in for it.

use anyhow::{Context, Result};
use reqwest::{Client, Response, header};
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::service::RunningService;
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::auth::{AuthClient, AuthorizationManager, AuthorizationRequest, OAuthState};
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::{RoleClient, ServiceExt as _};
use serde_json::{Value, json};
use url::Url;

pub const MCP_URL: &str = "http://localhost:18090/mcp";

// The accounts are in `setup/accounts/users.json`.
pub const ALICE: Person = Person("alice@example.com");
pub const BOB: Person = Person("bob@example.com");
/// Harvey is not in the group that may use myctx.
pub const HARVEY: Person = Person("harvey@example.com");
const PASSWORD: &str = "test-Password-123";

/// Nothing listens here. The test reads the code from the address.
const CALLBACK: &str = "http://127.0.0.1:9999/callback";

/// The email address of an account.
pub struct Person(&'static str);

pub struct Agent(RunningService<RoleClient, ()>);

impl Agent {
    /// Connect a new agent. It may also do what `more_scopes` allow, besides reading and writing.
    pub async fn connect(person: Person, more_scopes: &[&str]) -> Result<Self> {
        let client = AuthClient::new(Client::new(), sign_in(person, more_scopes).await?);
        let transport = StreamableHttpClientTransport::with_client(
            client,
            StreamableHttpClientTransportConfig::with_uri(MCP_URL),
        );
        Ok(Self(().serve(transport).await?))
    }

    pub async fn call(&self, tool: &'static str, arguments: Value) -> Result<Value> {
        let result = self.send(tool, arguments).await?;
        anyhow::ensure!(result.is_error != Some(true), "{tool} failed: {result:?}");
        Ok(result.into_typed()?)
    }

    /// Call a tool that must refuse. Returns the code of the error.
    pub async fn call_refused(&self, tool: &'static str, arguments: Value) -> Result<Value> {
        let result = self.send(tool, arguments).await?;
        anyhow::ensure!(result.is_error == Some(true), "{tool} worked: {result:?}");
        Ok(result.into_typed::<Value>()?["error"]["code"].take())
    }

    async fn send(&self, tool: &'static str, arguments: Value) -> Result<CallToolResult> {
        let arguments = serde_json::from_value(arguments)?;
        let request = CallToolRequestParams::new(tool).with_arguments(arguments);
        Ok(self.0.call_tool(request).await?)
    }
}

/// Everything from the first refused request to a token for this person.
pub async fn sign_in(person: Person, more_scopes: &[&str]) -> Result<AuthorizationManager> {
    let mut state = OAuthState::new(MCP_URL, None).await?;
    let scopes = ["openid", "context:read", "context:write"];
    let request = AuthorizationRequest::new(CALLBACK)
        .with_client_name("Test agent")
        .with_scopes(scopes.iter().chain(more_scopes).copied());
    state.start_authorization(request).await?;
    let page = Url::parse(&state.get_authorization_url().await?)?;
    let callback = fill_in_sign_in_page(&page, person).await?;
    state.handle_callback_url(&callback).await?;
    state.into_authorization_manager().context("not signed in")
}

/// What the page of Rauthy does in the browser. Returns the address it opens next.
pub(crate) async fn fill_in_sign_in_page(page: &Url, person: Person) -> Result<String> {
    // Rauthy refuses to sign in a browser without a name.
    let http = Client::builder().user_agent("Test browser").build()?;
    let response = http.get(page.clone()).send().await?.error_for_status()?;
    let cookies = cookies(&response)?;
    let html = response.text().await?;
    let (_, rest) = html
        .split_once(r#"<template id="tpl_csrf_token">"#)
        .context("no CSRF token on the sign-in page")?;
    let (csrf_token, _) = rest.split_once('<').context("unfinished page")?;

    // The page has to solve a small puzzle, which slows down guessing passwords.
    let puzzle = http.post(page.join("../pow")?).send().await?;
    let puzzle = puzzle.error_for_status()?.text().await?;
    let solution = tokio::task::spawn_blocking(move || spow::pow::Pow::work(&puzzle)).await??;

    // The form repeats the parameters of the address.
    let mut form: serde_json::Map<String, Value> = page
        .query_pairs()
        .map(|(name, value)| (name.into_owned(), json!(value)))
        .collect();
    if let Some(Value::String(scopes)) = form.remove("scope") {
        form.insert("scopes".to_owned(), scopes.split(' ').collect());
    }
    form.insert("email".to_owned(), json!(person.0));
    form.insert("password".to_owned(), json!(PASSWORD));
    form.insert("pow".to_owned(), json!(solution));
    let mut address = page.clone();
    address.set_query(None);
    let response = http
        .post(address)
        .header(header::COOKIE, cookies)
        .header("x-csrf-token", csrf_token)
        .json(&form)
        .send()
        .await?;
    let Some(next) = response.headers().get(header::LOCATION) else {
        anyhow::bail!("the sign-in service refused: {}", response.text().await?);
    };
    Ok(next.to_str()?.to_owned())
}

pub(crate) fn cookies(response: &Response) -> Result<String> {
    let cookies = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|cookie| Ok(cookie.to_str()?.split(';').next().unwrap_or_default()))
        .collect::<Result<Vec<_>>>()?;
    Ok(cookies.join("; "))
}

/// Upload a text file through a link and attach it to the document. Returns the ID of the file.
pub async fn upload(agent: &Agent, document: &Value, name: &str, contents: &str) -> Result<Value> {
    let link = json!({"document_id": document, "reason": "test"});
    let link = agent.call("upload_file", link).await?;
    put_file(&link, name, contents).await
}

/// Send the file to a link from either version of the server.
pub async fn put_file(link: &Value, name: &str, contents: &str) -> Result<Value> {
    let request = Client::new()
        .put(text(link, "raw_upload_url")?)
        .header("x-filename", name)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(contents.to_owned());
    let mut uploaded: Value = request.send().await?.error_for_status()?.json().await?;
    Ok(uploaded["file_id"].take())
}

pub fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value[name].as_str().with_context(|| format!("no {name}"))
}
