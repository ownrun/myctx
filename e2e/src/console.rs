//! A person who uses the web console, without a browser.

use anyhow::{Context as _, Result};
use reqwest::{Client, Method, Response, header, redirect};
use serde_json::Value;
use url::Url;

use crate::agent::{Person, cookies, fill_in_sign_in_page};

const URL: &str = "http://localhost:18090";

pub struct Console {
    http: Client,
    cookies: String,
    csrf_token: String,
}

impl Console {
    pub async fn sign_in(person: Person) -> Result<Self> {
        let http = Client::builder()
            .redirect(redirect::Policy::none())
            .build()?;
        let started = http.get(format!("{URL}/login")).send().await?;
        let page = Url::parse(&location(&started)?)?;
        let callback = fill_in_sign_in_page(&page, person).await?;
        let request = http
            .get(callback)
            .header(header::COOKIE, cookies(&started)?);
        let mut console = Self {
            cookies: cookies(&request.send().await?)?,
            csrf_token: String::new(),
            http,
        };
        let me: Value = console
            .request(Method::GET, "me", None)
            .await?
            .json()
            .await?;
        console.csrf_token = me["csrf_token"]
            .as_str()
            .with_context(|| format!("not signed in: {me}"))?
            .to_owned();
        Ok(console)
    }

    pub async fn get(&self, path: &str) -> Result<String> {
        Ok(self.request(Method::GET, path, None).await?.text().await?)
    }

    pub async fn send(&self, method: Method, path: &str, body: &Value) -> Result<Value> {
        let response = self.request(method, path, Some(body)).await?;
        Ok(response.json().await?)
    }

    async fn request(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Response> {
        let mut request = self
            .http
            .request(method, format!("{URL}/api/{path}"))
            .header(header::COOKIE, &self.cookies)
            .header(header::ORIGIN, URL)
            .header("x-csrf-token", &self.csrf_token);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await?;
        let status = response.status();
        if !status.is_success() {
            anyhow::bail!("{path}: {status}: {}", response.text().await?);
        }
        Ok(response)
    }
}

fn location(response: &Response) -> Result<String> {
    let next = response.headers().get(header::LOCATION);
    Ok(next.context("no redirect")?.to_str()?.to_owned())
}
