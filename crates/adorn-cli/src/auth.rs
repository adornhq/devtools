//! Only the direct browser flow opens the credential store. Automation uses
//! an explicit bearer and sandboxed agents use the host's private socket.
mod storage;

use std::env;
use std::io::{self, Read};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use adorn_api::{Client, Session};
use anyhow::{Context, Result, anyhow, bail, ensure};
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use oauth2::{CsrfToken, PkceCodeChallenge, PkceCodeVerifier};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::time::timeout;
use url::Url;

use storage::{Platform, Store};

const CLIENT: &str = "adorn-cli";
const SCOPE: &str = "platform.admin";
const LOGIN_TIMEOUT: Duration = Duration::from_secs(30 * 60);

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn setting(name: &str) -> Result<Option<String>> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(_) => bail!("{name} must contain valid text."),
    }
}

fn direct_client() -> Result<Client> {
    Ok(Client::new(
        setting("ADORN_API_ORIGIN")?.as_deref(),
        setting("ADORN_AUTH_ORIGIN")?.as_deref(),
    )?)
}

/// Check before opening the browser or local storage, even for listing accounts.
pub fn account_client() -> Result<Client> {
    ensure!(
        env::var_os("ADORN_AGENT_SOCKET").is_none() && env::var_os("ADORN_ACCESS_TOKEN").is_none(),
        "Account management is unavailable with ADORN_AGENT_SOCKET or ADORN_ACCESS_TOKEN."
    );
    direct_client()
}

fn supplied_bearer(stdin: bool) -> Result<Option<SecretString>> {
    let key = setting("ADORN_API_KEY")?.filter(|v| !v.is_empty());
    let token = setting("ADORN_ACCESS_TOKEN")?;
    ensure!(
        usize::from(stdin) + usize::from(key.is_some()) + usize::from(token.is_some()) <= 1,
        "Use only one of ADORN_API_KEY, ADORN_ACCESS_TOKEN or --api-key-stdin."
    );
    let value = if stdin {
        let mut value = String::new();
        io::stdin()
            .take(4097)
            .read_to_string(&mut value)
            .context("Could not read the API key from stdin.")?;
        value.truncate(value.trim_end_matches(['\n', '\r']).len());
        value
    } else if let Some(value) = token.or(key) {
        value
    } else {
        return Ok(None);
    };
    ensure!(
        !value.is_empty() && value.len() <= 4096 && value.bytes().all(|b| b.is_ascii_graphic()),
        "Invalid or empty bearer credential."
    );
    Ok(Some(value.into()))
}

struct Access {
    session: Session,
    saved: Option<(String, u64)>,
}

impl Access {
    fn open(platform: Option<&str>, stdin: bool) -> Result<Self> {
        if let Some(path) = env::var_os("ADORN_AGENT_SOCKET") {
            ensure!(
                !stdin
                    && env::var_os("ADORN_API_KEY").is_none()
                    && env::var_os("ADORN_ACCESS_TOKEN").is_none()
                    && env::var_os("ADORN_API_ORIGIN").is_none()
                    && env::var_os("ADORN_AUTH_ORIGIN").is_none(),
                "ADORN_AGENT_SOCKET cannot be combined with other credentials or origin overrides."
            );
            #[cfg(unix)]
            return Ok(Self {
                session: Session::agent_socket(path.as_ref())?,
                saved: None,
            });
            #[cfg(not(unix))]
            {
                let _ = path;
                bail!("ADORN_AGENT_SOCKET requires Unix socket support.");
            }
        }
        let client = direct_client()?;
        if let Some(token) = supplied_bearer(stdin)? {
            return Ok(Self {
                session: client.session(token),
                saved: None,
            });
        }
        let store = Store::read(&client)?;
        let uid = store.selected(platform)?;
        let expiry = store.live_expiry(uid)?;
        Ok(Self {
            session: client.session(store.token(uid)?),
            saved: Some((uid.to_owned(), expiry)),
        })
    }

    async fn identity(&self, expected: Option<&str>) -> Result<Value> {
        let mut identity = self.session.identity().await?;
        if let Some(uid) = expected {
            ensure!(
                identity["platformUid"] == uid,
                "The credential belongs to a different platform. Check `adorn whoami` and --platform."
            );
        }
        if let Some((_, expiry)) = &self.saved {
            identity["expiresAt"] = (*expiry).into();
        }
        Ok(identity)
    }
}

pub async fn session(platform: Option<&str>, stdin: bool) -> Result<Session> {
    let access = Access::open(platform, stdin)?;
    // The store already selected a grant by UID. External credentials and a
    // socket instead need a live check before a targeted operation.
    if platform.is_some() && access.saved.is_none() {
        access.identity(platform).await?;
    }
    Ok(access.session)
}

pub async fn whoami(platform: Option<&str>, stdin: bool) -> Result<Value> {
    let access = Access::open(platform, stdin)?;
    let expected = platform.or_else(|| access.saved.as_ref().map(|(uid, _)| uid.as_str()));
    access.identity(expected).await
}

pub fn switch(client: &Client, platform: Option<&str>) -> Result<Value> {
    let mut store = if platform.is_some() {
        Store::edit(client)?
    } else {
        Store::read(client)?
    };
    if let Some(uid) = platform {
        ensure!(
            supplied_bearer(false)?.is_none(),
            "Unset ADORN_API_KEY before switching saved platforms."
        );
        store.activate(uid)?;
    }
    Ok(store.list())
}

async fn revoke(client: &Client, token: &SecretString) -> Result<()> {
    let response = client
        .http()
        .post(format!("{}/revoke", client.issuer()))
        .form(&[("client_id", CLIENT), ("token", token.expose_secret())])
        .send()
        .await
        .map_err(|_| anyhow!("Could not reach the revocation endpoint. Retry logout."))?;
    ensure!(
        response.status().is_success(),
        "The issuer could not revoke this session. Retry logout."
    );
    Ok(())
}

pub async fn logout(client: &Client, platform: Option<&str>) -> Result<Value> {
    let mut store = Store::edit(client)?;
    let uid = store.selected(platform)?.to_owned();
    let token = store.token(&uid)?;
    revoke(client, &token).await?;
    store.remove(&uid)?;
    Ok(json!({"platformUid": uid, "loggedOut": true}))
}

fn matching_code(challenge: &str) -> String {
    let digest = Sha256::digest(challenge.as_bytes());
    format!(
        "{:02X}{:02X}-{:02X}{:02X}",
        digest[0], digest[1], digest[2], digest[3]
    )
}

#[derive(Deserialize)]
struct Token {
    access_token: SecretString,
    token_type: String,
    scope: String,
    expires_in: u64,
}

async fn exchange(
    client: &Client,
    callback: &str,
    verifier: &PkceCodeVerifier,
    code: &SecretString,
) -> Result<Value> {
    let requested = now();
    let response = client
        .http()
        .post(format!("{}/token", client.issuer()))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", CLIENT),
            ("redirect_uri", callback),
            ("code_verifier", verifier.secret().as_str()),
            ("code", code.expose_secret()),
        ])
        .send()
        .await
        .map_err(|_| {
            anyhow!("Could not reach the token endpoint. Run `adorn auth login` again.")
        })?;
    ensure!(
        response.status().is_success(),
        "Authorization failed or expired. Run `adorn auth login` again."
    );
    let token: Token = response
        .json()
        .await
        .map_err(|_| anyhow!("Invalid response from token endpoint."))?;
    ensure!(
        token.token_type.eq_ignore_ascii_case("bearer")
            && token.scope == SCOPE
            && (1..=28800).contains(&token.expires_in),
        "Unexpected OAuth grant."
    );
    let result = save_login(client, &token.access_token, requested + token.expires_in).await;
    if result.is_err() && revoke(client, &token.access_token).await.is_err() {
        eprintln!(
            "WARNING: Could not revoke the unsaved grant. Sign out in the browser to end it."
        );
    }
    result
}

async fn save_login(client: &Client, token: &SecretString, expiry: u64) -> Result<Value> {
    let mut identity = client.session(token.clone()).identity().await?;
    ensure!(
        identity["credentialType"] == "oauth",
        "Expected an OAuth identity."
    );
    let platform: Platform = serde_json::from_value(identity.clone())
        .map_err(|_| anyhow!("Invalid platform identity."))?;
    let mut store = Store::edit(client)?;
    let uid = platform.platform_uid.clone();
    let previous = store.previous(&uid)?;
    ensure!(
        expiry > now(),
        "Session expired during login. Sign in again."
    );
    let grant = store.stage(platform, expiry, token)?;
    if let Some(previous) = previous
        && previous.expose_secret() != token.expose_secret()
        && let Err(error) = revoke(client, &previous).await
    {
        store.erase(&uid, &grant)?;
        return Err(error.context("Could not replace the previous grant. Retry login."));
    }
    store.commit(uid, grant)?;
    identity["expiresAt"] = expiry.into();
    Ok(identity)
}

#[derive(Deserialize)]
struct Callback {
    state: String,
    iss: String,
    code: Option<SecretString>,
    error: Option<String>,
}

enum Decision {
    Code(SecretString),
    Denied,
    Error,
}

struct Approval {
    decision: Decision,
    finish: oneshot::Sender<&'static str>,
}

struct Pending {
    host: String,
    issuer: String,
    state: CsrfToken,
    accepted: Mutex<Option<oneshot::Sender<Approval>>>,
}

async fn receive(
    State(pending): State<Arc<Pending>>,
    headers: HeaderMap,
    query: Result<Query<Callback>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Ok(Query(reply)) = query else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if headers.get(header::HOST).and_then(|v| v.to_str().ok()) != Some(pending.host.as_str())
        || reply.iss != pending.issuer
        || reply.state != *pending.state.secret()
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let decision = match (reply.code, reply.error.as_deref()) {
        (Some(code), None) if !code.expose_secret().is_empty() => Decision::Code(code),
        (None, Some("access_denied")) => Decision::Denied,
        (None, Some(_)) => Decision::Error,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    // Ignore malformed or unrelated requests without spending the single valid callback.
    let Some(accepted) = pending
        .accepted
        .lock()
        .ok()
        .and_then(|mut sender| sender.take())
    else {
        return StatusCode::GONE.into_response();
    };
    let (finish, finished) = oneshot::channel();
    let _ = accepted.send(Approval { decision, finish });
    let status = finished.await.unwrap_or("error");
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        Redirect::to(&format!("{}/cli/complete?result={status}", pending.issuer)),
    )
        .into_response()
}

pub async fn login(client: &Client, no_browser: bool) -> Result<Value> {
    ensure!(
        supplied_bearer(false)?.is_none(),
        "Unset ADORN_API_KEY before browser login. It overrides saved approvals."
    );
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .context("Cannot start the local OAuth callback.")?;
    let host = listener.local_addr()?.to_string();
    let callback = format!("http://{host}/callback");
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let state = CsrfToken::new_random();
    let mut url = Url::parse(&format!("{}/authorize", client.issuer()))?;
    url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", CLIENT),
        ("scope", SCOPE),
        ("redirect_uri", &callback),
        ("code_challenge_method", "S256"),
        ("code_challenge", challenge.as_str()),
        ("state", state.secret()),
    ]);
    let (accepted, approval) = oneshot::channel();
    let pending = Pending {
        host,
        issuer: client.issuer().to_owned(),
        state,
        accepted: Mutex::new(Some(accepted)),
    };
    let app = Router::new()
        .route("/callback", get(receive))
        .with_state(Arc::new(pending));
    let (stop, stopped) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .await
    });

    eprintln!(
        "Match this code in your browser: {}",
        matching_code(challenge.as_str())
    );
    if no_browser || webbrowser::open(url.as_str()).is_err() {
        eprintln!("Open this URL on this computer to continue:\n{url}");
    }
    let approval = timeout(LOGIN_TIMEOUT, approval)
        .await
        .context("Authorization timed out. Run `adorn auth login` again.")?
        .context("The local callback stopped before authorization completed.")?;
    let (status, result) = match approval.decision {
        Decision::Code(code) => {
            let result = exchange(client, &callback, &verifier, &code).await;
            (if result.is_ok() { "success" } else { "error" }, result)
        }
        Decision::Denied => ("denied", Err(anyhow!("Authorization canceled."))),
        Decision::Error => (
            "error",
            Err(anyhow!(
                "Authorization failed. Run `adorn auth login` again."
            )),
        ),
    };
    let _ = approval.finish.send(status);
    let _ = stop.send(());
    // Flush the redirect before exiting. A second open connection cannot hold the CLI forever.
    let _ = timeout(Duration::from_secs(2), server).await;
    result
}
