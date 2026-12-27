use std::collections::HashMap;

use anyhow::{Context, Result};
use http::{StatusCode, header};
use reqwest::{Method, Response};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::fixtures::{TestServer, json_str};

#[derive(Clone)]
pub struct WebClient<'a> {
    pub env: &'a TestServer,
    pub cookie: String,
    pub csrf: String,
}

impl<'a> WebClient<'a> {
    /// Save these secret fields and remove all others, like the form in the console.
    pub async fn put_secret(&self, document: &str, data: Value) -> Result<Value> {
        let path = format!("/api/content/documents/{document}/secret");
        let versions = self.get_json(&format!("{path}/versions")).await?;
        let current: HashMap<&str, &Value> = versions
            .as_array()
            .context("versions")?
            .iter()
            .filter(|version| version["state"] == "current")
            .filter_map(|version| Some((version["name"].as_str()?, &version["id"])))
            .collect();
        let data = data.as_object().context("fields")?;
        let fields: Vec<Value> = data
            .iter()
            .map(|(name, value)| {
                json!({ "name": name, "value": value, "replaces": current.get(name.as_str()) })
            })
            .collect();
        let remove: Vec<_> = current
            .iter()
            .filter(|(name, _)| !data.contains_key(**name))
            .map(|(_, id)| id)
            .collect();
        let body = json!({ "fields": fields, "remove": remove });
        self.put_json(&path, body, StatusCode::OK).await
    }

    pub fn approval_id_from_url(url: &str) -> Result<&str> {
        let (_, id) = url.split_once("/a/").context("approval URL")?;
        anyhow::ensure!(
            !id.contains(['/', '?', '#']),
            "approval URL has trailing path, query, or fragment: {url}"
        );
        Uuid::parse_str(id).context("approval URL review ID")?;
        Ok(id)
    }

    pub async fn decide_secret(&self, pending: &Value, action: &str) -> Result<()> {
        assert_eq!(pending["status"], "pending");
        let id = Self::approval_id_from_url(json_str(pending, "approval_url")?)?;
        let path = format!("/api/secret-approvals/{id}");
        self.post_json(&path, json!({"action":action}), StatusCode::OK)
            .await?;
        Ok(())
    }

    pub async fn get(&self, path: &str) -> Result<Response> {
        Ok(self
            .env
            .http
            .get(self.env.url(path))
            .header(header::COOKIE, &self.cookie)
            .send()
            .await?)
    }

    pub async fn get_status(&self, path: &str, expected: StatusCode) -> Result<Response> {
        let resp = self.get(path).await?;
        assert_eq!(resp.status(), expected, "unexpected status for GET {path}");
        Ok(resp)
    }

    pub async fn get_json(&self, path: &str) -> Result<Value> {
        let resp = self.get_status(path, StatusCode::OK).await?;
        Ok(resp.json().await?)
    }

    pub async fn api(&self, method: Method, path: &str, body: Option<Value>) -> Result<Response> {
        self.env
            .sources_api(method, path, Some(&self.cookie), Some(&self.csrf), body)
            .await
    }

    pub async fn req_status(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        expected: StatusCode,
    ) -> Result<Response> {
        let resp = self.api(method.clone(), path, body).await?;
        assert_eq!(
            resp.status(),
            expected,
            "unexpected status for {method} {path}"
        );
        Ok(resp)
    }

    pub async fn req_json(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        expected: StatusCode,
    ) -> Result<Value> {
        let resp = self.req_status(method, path, body, expected).await?;
        Ok(resp.json().await?)
    }

    pub async fn post_json(&self, path: &str, body: Value, expected: StatusCode) -> Result<Value> {
        self.req_json(Method::POST, path, Some(body), expected)
            .await
    }

    pub async fn put_json(&self, path: &str, body: Value, expected: StatusCode) -> Result<Value> {
        self.req_json(Method::PUT, path, Some(body), expected).await
    }

    pub async fn delete_json(
        &self,
        path: &str,
        body: Option<Value>,
        expected: StatusCode,
    ) -> Result<Value> {
        self.req_json(Method::DELETE, path, body, expected).await
    }

    pub async fn post_status(
        &self,
        path: &str,
        body: Value,
        expected: StatusCode,
    ) -> Result<Response> {
        self.req_status(Method::POST, path, Some(body), expected)
            .await
    }

    pub async fn put_status(
        &self,
        path: &str,
        body: Value,
        expected: StatusCode,
    ) -> Result<Response> {
        self.req_status(Method::PUT, path, Some(body), expected)
            .await
    }

    pub async fn expect_err(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        expected_status: StatusCode,
        expected_code: &str,
    ) -> Result<Value> {
        let json = self
            .req_json(method.clone(), path, body, expected_status)
            .await?;
        assert_eq!(
            json["code"], expected_code,
            "unexpected error code for {method} {path}: {json}"
        );
        Ok(json)
    }

    pub async fn post_bad_origin(&self, path: &str, body: Value) -> Result<Response> {
        Ok(self
            .env
            .http
            .post(self.env.url(path))
            .header(header::ORIGIN, "https://evil.example")
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .json(&body)
            .send()
            .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_id_from_url_validates_short_link_format() -> Result<()> {
        let id = "01960000-0000-7000-8000-000000000001";
        assert_eq!(
            WebClient::approval_id_from_url(&format!("https://ctx.example.com/a/{id}"))?,
            id
        );
        [
            "https://ctx.example.com/?tab=secrets#approval-01960000-0000-7000-8000-000000000001",
            "https://ctx.example.com/a/not-a-uuid",
            "https://ctx.example.com/a/01960000-0000-7000-8000-000000000001/",
            "https://ctx.example.com/a/01960000-0000-7000-8000-000000000001?x=1",
            "https://ctx.example.com/a/01960000-0000-7000-8000-000000000001#frag",
        ]
        .into_iter()
        .for_each(|bad| {
            assert!(
                WebClient::approval_id_from_url(bad).is_err(),
                "expected error for {bad}"
            );
        });
        Ok(())
    }
}
