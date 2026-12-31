use std::fmt::Display;

use anyhow::{Context, Result};
use http::{StatusCode, header};
use myctx_types::ApprovalTime;
use reqwest::{Method, Response};
use serde::Serialize;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::fixtures::{TestServer, json_str};

/// The body of a console request that names records with the revisions that the page showed, and `more` fields.
pub fn shown<I: Display, R: Into<Value>>(
    records: impl IntoIterator<Item = (I, R)>,
    more: Value,
) -> Value {
    let revisions: Map<String, Value> = records
        .into_iter()
        .map(|(id, revision)| (id.to_string(), revision.into()))
        .collect();
    let ids: Vec<_> = revisions.keys().collect();
    let mut body = json!({ "ids": ids, "expected_revisions": revisions });
    if let (Value::Object(body), Value::Object(more)) = (&mut body, more) {
        body.extend(more);
    }
    body
}

/// Who has records: `POST` shares them, `PUT` changes a role, `DELETE` stops sharing.
pub const RECORD_ACCESS: &str = "/api/content/records/access";

/// The body of a call that changes these records.
pub fn named(ids: impl Serialize, mut body: Value) -> Result<Value> {
    body["ids"] = serde_json::to_value(ids)?;
    Ok(body)
}

#[derive(Clone)]
pub struct WebClient<'a> {
    pub env: &'a TestServer,
    pub cookie: String,
    pub csrf: String,
}

impl<'a> WebClient<'a> {
    /// Mark a record as sensitive, or no longer, like the switch in the console.
    pub async fn set_sensitive(&self, record: &str, sensitive: bool) -> Result<()> {
        let path = format!("/api/content/records/{record}?include_archived=true");
        let revision = &self.get_json(&path).await?["revision"];
        let body = shown(
            [(record, revision.clone())],
            json!({ "sensitive": sensitive }),
        );
        self.change(Method::PUT, "/api/content/records/sensitive", body)
            .await?;
        Ok(())
    }

    /// Make a change, and confirm it if the server asks for that.
    pub async fn change(&self, method: Method, path: &str, mut body: Value) -> Result<Value> {
        let answer = self.api(method.clone(), path, Some(body.clone())).await?;
        let answer = if answer.status() == StatusCode::CONFLICT {
            let asked: Value = answer.json().await?;
            assert_eq!(asked["code"], "person_required", "{asked}");
            body["seen"] = asked["error"]["details"]["seen"].clone();
            self.api(method.clone(), path, Some(body.clone())).await?
        } else {
            answer
        };
        let status = answer.status();
        let answer = answer.json().await?;
        assert!(
            status.is_success(),
            "{method} {path}: {body}: {status}: {answer}"
        );
        Ok(answer)
    }

    /// Move records to the trash.
    pub async fn delete(&self, body: Value) -> Result<Value> {
        self.change(Method::POST, "/api/content/records/delete", body)
            .await
    }

    /// Invite somebody to a circle.
    pub async fn invite(&self, circle: &str, member: &str, role: &str) -> Result<Value> {
        let path = format!("/api/circles/{circle}/members");
        let body = json!({ "member": member, "role": role });
        self.change(Method::POST, &path, body).await
    }

    /// Share records with one `member` or `circle`, and a `role`.
    pub async fn share(&self, ids: impl Serialize, with: Value) -> Result<Value> {
        self.change(Method::POST, RECORD_ACCESS, named(ids, with)?)
            .await
    }

    pub async fn set_role(&self, ids: impl Serialize, with: Value) -> Result<Value> {
        self.change(Method::PUT, RECORD_ACCESS, named(ids, with)?)
            .await
    }

    pub async fn unshare(&self, ids: impl Serialize, with: Value) -> Result<Value> {
        self.change(Method::DELETE, RECORD_ACCESS, named(ids, with)?)
            .await
    }

    pub async fn leave(&self, ids: impl Serialize) -> Result<Value> {
        let path = "/api/content/records/leave";
        self.change(Method::POST, path, named(ids, json!({}))?)
            .await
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

    /// Allow or deny a change that an assistant asked for with this `PERSON_REQUIRED`, and get what the person saw.
    pub async fn answer_change(&self, refused: &Value, allow: bool) -> Result<Value> {
        let url = json_str(&refused["error"]["details"], "approval_url")?;
        let path = format!("/api/questions/{}", Self::approval_id_from_url(url)?);
        let change = self.get_json(&path).await?["change"].clone();
        let answer = if allow {
            json!({ "seen": change["seen"] })
        } else {
            json!({})
        };
        self.post_json(&path, answer, StatusCode::OK).await?;
        Ok(change)
    }

    /// Answer the result of `create_approval_link`: allow all that the assistant asked for, or deny it.
    pub async fn answer(&self, asked: &Value, time: Option<ApprovalTime>) -> Result<Value> {
        let id = Self::approval_id_from_url(json_str(asked, "approval_url")?)?;
        let path = format!("/api/questions/{id}");
        let question = self.get_json(&path).await?;
        let allow: Vec<_> =
            time.iter()
                .flat_map(|time| {
                    question["records"].as_array().into_iter().flatten().map(
                        move |row| json!({ "id": row["id"], "level": row["asked"], "time": time }),
                    )
                })
                .collect();
        self.post_json(&path, json!({ "allow": allow }), StatusCode::OK)
            .await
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
            .connected_accounts_api(method, path, Some(&self.cookie), Some(&self.csrf), body)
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
            "https://ctx.example.com/?question=01960000-0000-7000-8000-000000000001",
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
