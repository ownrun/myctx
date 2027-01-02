//! A person who signs in to the web console, without a browser.

use anyhow::{Context as _, Result};
use reqwest::header::{COOKIE, HeaderMap, LOCATION, ORIGIN};
use reqwest::{Client, redirect};
use serde_json::Value;
use url::Url;

use crate::agent::{Person, cookies, fill_in_sign_in_page, text};

pub const CONSOLE_URL: &str = "http://localhost:18090";

/// Returns a client that sends what the browser of this person sends.
pub async fn sign_in_to_console(person: Person) -> Result<Client> {
    let http = Client::builder()
        .redirect(redirect::Policy::none())
        .build()?;
    let login = http.get(format!("{CONSOLE_URL}/login")).send().await?;
    let page = login.headers().get(LOCATION).context("no sign-in page")?;
    let callback = fill_in_sign_in_page(&Url::parse(page.to_str()?)?, person).await?;
    let request = http.get(callback).header(COOKIE, cookies(&login)?);
    let session = cookies(&request.send().await?)?;

    let me = http.get(format!("{CONSOLE_URL}/api/me"));
    let me: Value = me.header(COOKIE, &session).send().await?.json().await?;
    let headers = HeaderMap::from_iter([
        (COOKIE, session.parse()?),
        (ORIGIN, CONSOLE_URL.parse()?),
        ("x-csrf-token".parse()?, text(&me, "csrf_token")?.parse()?),
    ]);
    Ok(Client::builder().default_headers(headers).build()?)
}
