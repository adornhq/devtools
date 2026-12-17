//! Verify the actual executable cannot mix a host-supplied session with
//! ambient credentials, OAuth state or a user-controlled API origin.
use assert_cmd::Command;
use serde_json::{Value, json};
use std::{path::Path, time::Duration};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{header, method, path},
};

fn cli(root: &Path) -> Command {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("adorn"));
    command
        .timeout(Duration::from_secs(5))
        .env("ADORN_CONFIG_DIR", root.join("never-open"))
        .env_remove("ADORN_AGENT_SOCKET")
        .env_remove("ADORN_API_KEY")
        .env_remove("ADORN_ACCESS_TOKEN")
        .env_remove("ADORN_API_ORIGIN")
        .env_remove("ADORN_AUTH_ORIGIN");
    command
}

fn failure(command: &mut Command) -> Value {
    let result = command.assert().failure();
    let output = result.get_output();
    assert!(output.stdout.is_empty());
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert!(!error.to_string().contains("never-print"));
    assert!(error["error"]["code"].is_string());
    error
}

#[tokio::test]
async fn access_token_is_ephemeral_and_checks_the_target() {
    let root = tempfile::tempdir().unwrap();
    let api = MockServer::start().await;
    let identity = json!({"credentialType":"agent","platformUid":"p_bound"});
    Mock::given(method("GET"))
        .and(path("/v1/platform"))
        .and(header("authorization", "Bearer never-print-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&identity))
        .expect(2)
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/marketplaces"))
        .and(header("authorization", "Bearer never-print-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items":[]})))
        .expect(1)
        .mount(&api)
        .await;
    let trusted = || {
        let mut command = cli(root.path());
        command
            .env("ADORN_ACCESS_TOKEN", "never-print-token")
            .env("ADORN_API_ORIGIN", api.uri())
            .env("ADORN_AUTH_ORIGIN", api.uri());
        command
    };
    trusted()
        .args(["whoami"])
        .assert()
        .success()
        .stderr("")
        .stdout(format!("{identity}\n"));
    trusted()
        .args(["marketplaces", "list"])
        .assert()
        .success()
        .stderr("");
    let mismatch = failure(trusted().args([
        "--platform",
        "p_other",
        "platform",
        "rename",
        "--name",
        "Denied",
    ]));
    assert!(
        mismatch["error"]["message"]
            .as_str()
            .unwrap()
            .contains("different platform")
    );
    failure(
        trusted()
            .env("ADORN_API_KEY", "never-print-key")
            .arg("whoami"),
    );
    failure(trusted().args(["whoami", "--api-key-stdin"]));
    failure(trusted().env("ADORN_ACCESS_TOKEN", "").arg("whoami"));
    failure(
        trusted()
            .env("ADORN_ACCESS_TOKEN", "never-print\nvalue")
            .arg("whoami"),
    );
    for args in [
        &["switch"][..],
        &["auth", "login", "--no-browser"],
        &["auth", "logout"],
    ] {
        failure(trusted().args(args));
    }
    assert_eq!(api.received_requests().await.unwrap().len(), 3);
    assert!(!root.path().join("never-open").exists());
}

#[test]
fn a_broken_socket_never_falls_back_to_bearer_or_storage() {
    let root = tempfile::tempdir().unwrap();
    let agent = || {
        let mut command = cli(root.path());
        command.env("ADORN_AGENT_SOCKET", root.path().join("missing.sock"));
        command
    };
    for (name, value) in [
        ("ADORN_API_KEY", "never-print-key"),
        ("ADORN_ACCESS_TOKEN", "never-print-token"),
        ("ADORN_API_ORIGIN", "http://localhost:9020"),
        ("ADORN_AUTH_ORIGIN", "http://localhost:9021"),
    ] {
        let error = failure(agent().env(name, value).arg("whoami"));
        assert!(
            error["error"]["message"]
                .as_str()
                .unwrap()
                .contains("ADORN_AGENT_SOCKET")
        );
    }
    for args in [
        &["switch"][..],
        &["switch", "p2"],
        &["auth", "login", "--no-browser"],
        &["auth", "logout"],
        &["whoami", "--api-key-stdin"],
    ] {
        let error = failure(agent().args(args));
        assert!(
            error["error"]["message"]
                .as_str()
                .unwrap()
                .contains("ADORN_AGENT_SOCKET")
        );
    }
    for path in ["", "relative.sock"] {
        let error = failure(agent().env("ADORN_AGENT_SOCKET", path).arg("whoami"));
        assert!(
            error["error"]["message"]
                .as_str()
                .unwrap()
                .contains("ADORN_AGENT_SOCKET")
        );
    }
    failure(agent().arg("whoami"));
    for args in [
        &["commands", "--json"][..],
        &["schema", "marketplaces", "list"],
        &["marketplaces", "list", "--dry-run"],
    ] {
        agent().args(args).assert().success().stderr("");
    }
    assert!(!root.path().join("never-open").exists());
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_calls_only_the_run_socket_and_sends_no_credentials() {
    use axum::{
        Router,
        body::Bytes,
        http::{HeaderMap, Method, StatusCode, Uri},
    };
    use tokio::net::UnixListener;

    let root = tempfile::tempdir_in("/tmp").unwrap();
    let socket = root.path().join("run.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let (sent, mut received) = tokio::sync::mpsc::unbounded_channel();
    let identity = json!({"credentialType":"agent","platformUid":"p_bound"});
    let data = identity.to_string();
    let app = Router::new().fallback(
        move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
            let data = data.clone();
            let route = (method.clone(), uri.to_string());
            sent.send((route.clone(), headers, body)).unwrap();
            async move {
                let mut headers = HeaderMap::new();
                let (status, content) = match (route.0, route.1.as_str()) {
                    (Method::GET, "/v1/platform") => (StatusCode::OK, data),
                    (Method::POST, "/v1/marketplaces") => {
                        (StatusCode::CREATED, r#"{"name":"Demo"}"#.into())
                    }
                    (Method::GET, "/v1/marketplaces?search=redirect") => {
                        headers.insert("location", "http://localhost/v1/platform".parse().unwrap());
                        (StatusCode::TEMPORARY_REDIRECT, String::new())
                    }
                    _ => (
                        StatusCode::FORBIDDEN,
                        r#"{"error":{"code":"forbidden"}}"#.into(),
                    ),
                };
                (status, headers, content)
            }
        },
    );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let agent = || {
        let mut command = cli(root.path());
        command
            .env("ADORN_AGENT_SOCKET", &socket)
            .env("HTTP_PROXY", "http://127.0.0.1:1");
        command
    };
    agent()
        .arg("whoami")
        .assert()
        .success()
        .stderr("")
        .stdout(format!("{identity}\n"));
    let create = [
        "marketplaces",
        "create",
        "--name",
        "Demo",
        "--idempotency-key",
        "test",
    ];
    failure(agent().args(["--platform", "p_other"]).args(create));
    agent()
        .args(["--platform", "p_bound"])
        .args(create)
        .assert()
        .success()
        .stderr("");
    let error = failure(agent().args(["api-keys", "list"]));
    assert_eq!(error["error"]["status"], 403);
    let redirect = failure(agent().args(["marketplaces", "list", "--search", "redirect"]));
    assert_eq!(redirect["error"]["status"], 307);
    let mut requests = Vec::new();
    while let Ok(((method, route), headers, body)) = received.try_recv() {
        for name in ["authorization", "proxy-authorization", "cookie"] {
            assert!(!headers.contains_key(name));
        }
        assert_eq!(headers["host"], "localhost");
        if method == Method::POST {
            assert_eq!(headers["idempotency-key"], "test");
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"name":"Demo"})
            );
        }
        requests.push((method, route));
    }
    assert_eq!(
        requests,
        [
            (Method::GET, "/v1/platform".to_owned()),
            (Method::GET, "/v1/platform".to_owned()),
            (Method::GET, "/v1/platform".to_owned()),
            (Method::POST, "/v1/marketplaces".to_owned()),
            (Method::GET, "/v1/api-keys".to_owned()),
            (Method::GET, "/v1/marketplaces?search=redirect".to_owned()),
        ]
    );
    assert!(!root.path().join("never-open").exists());
    server.abort();
}
