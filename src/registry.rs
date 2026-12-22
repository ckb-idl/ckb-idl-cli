//! Minimal client for the Script Registry publication and read APIs.

use serde::Serialize;
use serde_json::Value;

use crate::error::CliError;

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct RegistryClient {
    http: reqwest::Client,
    base_url: String,
    session_cookie: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ReleaseArtifact<'a> {
    pub sha256: &'a str,
    pub role: &'a str,
    pub filename: &'a str,
}

impl RegistryClient {
    pub fn new(base_url: &str, session: Option<&str>) -> Result<Self, CliError> {
        let base_url = base_url.trim_end_matches('/');
        let parsed = reqwest::Url::parse(base_url).map_err(|error| CliError::Registry {
            operation: "configure".into(),
            status: None,
            message: format!("registry URL is invalid: {error}"),
        })?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err(CliError::Registry {
                operation: "configure".into(),
                status: None,
                message: "registry URL must use http or https and include a host".into(),
            });
        }
        let session_cookie = session.map(normalize_session_cookie).transpose()?;
        Ok(Self {
            http: reqwest::Client::builder()
                .build()
                .map_err(|error| CliError::Registry {
                    operation: "configure".into(),
                    status: None,
                    message: error.to_string(),
                })?,
            base_url: base_url.to_string(),
            session_cookie,
        })
    }

    pub fn require_session(&self, operation: &str) -> Result<(), CliError> {
        if self.session_cookie.is_some() {
            Ok(())
        } else {
            Err(CliError::Registry {
                operation: operation.to_string(),
                status: None,
                message: "this operation requires --session-cookie or CKB_REGISTRY_SESSION".into(),
            })
        }
    }

    pub async fn upload_artifact(
        &self,
        namespace: &str,
        kind: &str,
        media_type: &str,
        digest: &str,
        bytes: Vec<u8>,
    ) -> Result<Value, CliError> {
        self.send_bytes(
            "upload_artifact",
            format!("/namespaces/{namespace}/artifacts"),
            kind,
            media_type,
            digest,
            bytes,
        )
        .await
    }

    pub async fn publish_release(
        &self,
        namespace: &str,
        package: &str,
        version: &str,
        summary: Option<&str>,
        release_notes: Option<&str>,
        artifacts: &[ReleaseArtifact<'_>],
    ) -> Result<Value, CliError> {
        let body = serde_json::json!({
            "version": version,
            "summary": summary,
            "release_notes": release_notes,
            "metadata": {},
            "artifacts": artifacts,
        });
        self.send_json(
            "publish_release",
            reqwest::Method::POST,
            format!("/namespaces/{namespace}/packages/{package}/releases"),
            Some(body),
        )
        .await
    }

    pub async fn register_deployment(
        &self,
        namespace: &str,
        package: &str,
        version: &str,
        request: Value,
    ) -> Result<Value, CliError> {
        self.send_json(
            "register_deployment",
            reqwest::Method::POST,
            format!("/namespaces/{namespace}/packages/{package}/releases/{version}/deployments"),
            Some(request),
        )
        .await
    }

    pub async fn get_release(
        &self,
        namespace: &str,
        package: &str,
        version: &str,
    ) -> Result<Value, CliError> {
        self.send_json(
            "get_release",
            reqwest::Method::GET,
            format!("/namespaces/{namespace}/packages/{package}/releases/{version}"),
            None,
        )
        .await
    }

    /// Checks the Registry liveness endpoint, or dependency readiness when
    /// `ready` is requested. Both endpoints are intentionally public.
    pub async fn ping(&self, ready: bool) -> Result<Value, CliError> {
        self.send_json(
            "ping",
            reqwest::Method::GET,
            if ready { "/health/ready" } else { "/health" }.into(),
            None,
        )
        .await
    }

    async fn send_bytes(
        &self,
        operation: &str,
        path: String,
        kind: &str,
        media_type: &str,
        digest: &str,
        bytes: Vec<u8>,
    ) -> Result<Value, CliError> {
        let mut request = self.http.post(self.url(&path));
        request = self.add_cookie(request);
        let response = request
            .header(reqwest::header::CONTENT_TYPE, media_type)
            .header("x-artifact-kind", kind)
            .header("x-artifact-sha256", digest)
            .body(bytes)
            .send()
            .await
            .map_err(|error| registry_error(operation, None, error.to_string()))?;
        decode_response(operation, response).await
    }

    async fn send_json(
        &self,
        operation: &str,
        method: reqwest::Method,
        path: String,
        body: Option<Value>,
    ) -> Result<Value, CliError> {
        let mut request = self.http.request(method, self.url(&path));
        request = self.add_cookie(request);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request
            .send()
            .await
            .map_err(|error| registry_error(operation, None, error.to_string()))?;
        decode_response(operation, response).await
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    fn add_cookie(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(cookie) = self.session_cookie.as_ref() {
            request.header(reqwest::header::COOKIE, cookie)
        } else {
            request
        }
    }
}

async fn decode_response(operation: &str, response: reqwest::Response) -> Result<Value, CliError> {
    let status = response.status();
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err(registry_error(
            operation,
            Some(status.as_u16()),
            "registry response exceeded the 1 MiB limit".into(),
        ));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|error| registry_error(operation, Some(status.as_u16()), error.to_string()))?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(registry_error(
            operation,
            Some(status.as_u16()),
            "registry response exceeded the 1 MiB limit".into(),
        ));
    }
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice::<Value>(&bytes).map_err(|error| {
            registry_error(
                operation,
                Some(status.as_u16()),
                format!("registry returned invalid JSON: {error}"),
            )
        })?
    };
    if !status.is_success() {
        let message = value
            .get("message")
            .and_then(Value::as_str)
            .map(sanitize)
            .unwrap_or_else(|| format!("registry returned HTTP {}", status.as_u16()));
        return Err(registry_error(operation, Some(status.as_u16()), message));
    }
    Ok(value)
}

fn normalize_session_cookie(value: &str) -> Result<String, CliError> {
    let value = value.trim();
    if value.is_empty() || value.contains(['\r', '\n', ';']) {
        return Err(registry_error(
            "configure",
            None,
            "session cookie contains invalid characters".into(),
        ));
    }
    if value.starts_with("registry_session=") {
        Ok(value.to_string())
    } else {
        Ok(format!("registry_session={value}"))
    }
}

fn sanitize(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_control())
        .take(512)
        .collect()
}

fn registry_error(operation: &str, status: Option<u16>, message: String) -> CliError {
    CliError::Registry {
        operation: operation.to_string(),
        status,
        message: sanitize(&message),
    }
}

#[cfg(test)]
mod tests {
    use super::RegistryClient;

    #[test]
    fn normalizes_session_cookie_without_accepting_headers() {
        let client = RegistryClient::new("http://localhost:3000/", Some("opaque-token"))
            .expect("client config");
        assert!(client.require_session("publish").is_ok());
        assert!(RegistryClient::new("http://localhost:3000", Some("a\nb")).is_err());
    }

    #[test]
    fn rejects_invalid_registry_url() {
        assert!(RegistryClient::new("not a URL", None).is_err());
    }
}
