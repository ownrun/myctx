use anyhow::{Context, Result};
use http::{StatusCode, header};
use reqwest::{Method, Response};
use serde_json::{Value, json};

use crate::fixtures::{TestServer, json_str};

#[derive(Clone)]
pub struct WebClient<'a> {
    pub env: &'a TestServer,
    pub cookie: String,
    pub csrf: String,
}

impl<'a> WebClient<'a> {
    pub async fn put_secret(&self, document: &str, version: i32, data: Value) -> Result<Value> {
        self.put_json(
            &format!("/api/content/documents/{document}/secret"),
            json!({"data":data, "expected_version":version}),
            StatusCode::OK,
        )
        .await
    }

    pub async fn decide_secret(&self, pending: &Value, action: &str) -> Result<()> {
        assert_eq!(pending["status"], "pending");
        let id = json_str(pending, "approval_url")?
            .split_once("#approval-")
            .context("approval URL")?
            .1;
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
