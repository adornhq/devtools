use super::{Call, Format, Operation};
use reqwest::{header, redirect, retry};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use std::{net::Ipv4Addr, time::Duration};
use url::Url;

#[derive(thiserror::Error, Debug)]
pub enum ApiError {
    #[error("Invalid Adorn origins. Set both local origins or use the defaults.")]
    Origin,
    #[error("The request or response does not match the platform contract.")]
    Contract,
    #[error("{0}")]
    Input(String),
    #[error("Request failed. Check the current state before retrying a write.")]
    Transport(#[source] reqwest::Error),
    #[error("Adorn returned HTTP {status}")]
    Http { status: u16, detail: Value },
}

fn transport(error: reqwest::Error) -> ApiError {
    ApiError::Transport(error.without_url())
}

pub enum Response {
    Json(Value),
    Image(Vec<u8>),
    Font(Vec<u8>),
    Empty,
}

pub struct Client {
    http: reqwest::Client,
    api: Url,
    issuer: String,
}

/// API sessions are constructed with either a bearer for a direct origin
/// or a delegated socket. The socket transport never receives a secret.
pub struct Session {
    http: reqwest::Client,
    api: Url,
    bearer: Option<SecretString>,
}

fn http_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .user_agent(concat!("adorn/", env!("CARGO_PKG_VERSION")))
        .redirect(redirect::Policy::none())
        .retry(retry::never())
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(60))
}

impl Client {
    /// Production is fixed. A checkout may override both origins together,
    /// restricted to the local machine and kept in its own credential namespace.
    pub fn new(api: Option<&str>, issuer: Option<&str>) -> Result<Self, ApiError> {
        let mut builder = http_builder();
        let (api, issuer) = match (api, issuer) {
            (None, None) => ("https://api.adornhq.com", "https://auth.adornhq.com"),
            (Some(api), Some(issuer)) => {
                builder = builder.no_proxy();
                for origin in [api, issuer] {
                    let url = Url::parse(origin).map_err(|_| ApiError::Origin)?;
                    let host = url.host_str().ok_or(ApiError::Origin)?;
                    if url.scheme() != "http"
                        || url.origin().ascii_serialization() != origin.trim_end_matches('/')
                        || !(host == "127.0.0.1"
                            || host == "localhost"
                            || host.ends_with(".localhost"))
                    {
                        return Err(ApiError::Origin);
                    }
                    builder = builder.resolve(host, (Ipv4Addr::LOCALHOST, 0).into());
                }
                (api, issuer)
            }
            _ => return Err(ApiError::Origin),
        };
        Ok(Self {
            http: builder.build().map_err(transport)?,
            api: Url::parse(api.trim_end_matches('/')).map_err(|_| ApiError::Origin)?,
            issuer: issuer.trim_end_matches('/').into(),
        })
    }
    pub fn origin(&self) -> &str {
        self.api.as_str().trim_end_matches('/')
    }
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    pub fn session(&self, token: SecretString) -> Session {
        Session {
            http: self.http.clone(),
            api: self.api.clone(),
            bearer: Some(token),
        }
    }
}

impl Session {
    /// The loopback name is only the HTTP Host. Reqwest connects exclusively
    /// through the supplied Unix socket, without DNS, proxy or TCP fallback.
    #[cfg(unix)]
    pub fn agent_socket(path: &std::path::Path) -> Result<Self, ApiError> {
        if !path.is_absolute() {
            return Err(ApiError::Input(
                "ADORN_AGENT_SOCKET must be an absolute Unix socket path.".into(),
            ));
        }
        Ok(Self {
            http: http_builder()
                .no_proxy()
                .unix_socket(path)
                .build()
                .map_err(transport)?,
            api: Url::parse("http://localhost").map_err(|_| ApiError::Origin)?,
            bearer: None,
        })
    }

    pub async fn identity(&self) -> Result<Value, ApiError> {
        let op = Operation::find("platform", "get").ok_or(ApiError::Contract)?;
        let call = op.prepare(Default::default(), None)?;
        match self.execute(&call).await? {
            Response::Json(identity) if identity["platformUid"].is_string() => Ok(identity),
            _ => Err(ApiError::Contract),
        }
    }

    pub async fn execute(&self, call: &Call) -> Result<Response, ApiError> {
        let mut url = self.api.clone();
        url.path_segments_mut()
            .map_err(|_| ApiError::Origin)?
            .clear()
            .extend(&call.path);
        let op = call.operation;
        let method = op.method.parse().map_err(|_| ApiError::Contract)?;
        let mut request = self.http.request(method, url);
        if let Some(token) = &self.bearer {
            request = request.bearer_auth(token.expose_secret());
        }
        if !call.query.is_empty() {
            request = request.query(&call.query);
        }
        for (name, value) in &call.headers {
            request = request.header(name, value.as_str().ok_or(ApiError::Contract)?);
        }
        if let Some(body) = &call.body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(transport)?;
        let status = response.status().as_u16();
        if !response.status().is_success() {
            let headers = response.headers();
            let request_id = headers
                .get("request-id")
                .and_then(|h| h.to_str().ok())
                .map(String::from);
            let retry_after = headers
                .get(header::RETRY_AFTER)
                .and_then(|h| h.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok());
            let mut detail = response
                .json::<Value>()
                .await
                .ok()
                .and_then(|v| v.get("error").filter(|v| v.is_object()).cloned())
                .unwrap_or_else(
                    || json!({"code":"http_error","message":"Unexpected HTTP response"}),
                );
            detail["status"] = status.into();
            if let Some(id) = request_id {
                detail["requestId"] = id.into();
            }
            if let Some(wait) = retry_after {
                detail["retryAfter"] = wait.into();
            }
            return Err(ApiError::Http { status, detail });
        }
        if !op.statuses.contains(&status) {
            return Err(ApiError::Contract);
        }
        match op.response {
            Format::Json => Ok(Response::Json(response.json().await.map_err(transport)?)),
            Format::Empty => Ok(Response::Empty),
            Format::Image | Format::Font => {
                let media = response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|h| h.to_str().ok());
                let decode = match (op.response, media) {
                    (Format::Image, Some("image/png" | "image/jpeg")) => Response::Image,
                    (Format::Font, Some("font/woff2")) => Response::Font,
                    _ => return Err(ApiError::Contract),
                };
                Ok(decode(response.bytes().await.map_err(transport)?.to_vec()))
            }
        }
    }
}
