use assert_cmd::Command;
use serde_json::{Value, json};
use std::fs;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_json, header, method, path, query_param},
};

fn cli() -> Command {
    let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("adorn"));
    for key in [
        "ADORN_AGENT_SOCKET",
        "ADORN_ACCESS_TOKEN",
        "ADORN_API_KEY",
        "ADORN_AUTH_ORIGIN",
        "ADORN_API_ORIGIN",
        "ADORN_CONFIG_DIR",
    ] {
        cmd.env_remove(key);
    }
    cmd
}
fn at(server: &MockServer) -> Command {
    let mut command = cli();
    command
        .env("ADORN_API_ORIGIN", server.uri())
        .env("ADORN_AUTH_ORIGIN", server.uri())
        .env("ADORN_API_KEY", "dummy-credential");
    command
}

#[test]
fn update_rejects_platform_credentials_and_agent_mode() {
    for args in [
        &["update", "--platform", "test"][..],
        &["update", "--api-key-stdin"],
    ] {
        cli().args(args).assert().failure().stdout("");
    }
    let result = cli()
        .args(["update", "--check", "--json"])
        .env("ADORN_AGENT_SOCKET", "agent.sock")
        .assert()
        .failure()
        .stdout("");
    let error: Value = serde_json::from_slice(&result.get_output().stderr).unwrap();
    assert_eq!(error["error"]["code"], "cli_error");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("ADORN_AGENT_SOCKET")
    );
}

#[test]
fn discovery_and_preview_are_offline_and_redact_input() {
    for args in [
        &["commands", "--json"][..],
        &["search", "signing key"],
        &["schema", "marketplaces", "create"],
    ] {
        let result = cli()
            .args(args)
            .env("ADORN_AUTH_ORIGIN", "invalid")
            .assert()
            .success();
        let data: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
        assert!(data.is_object() || !data.as_array().unwrap().is_empty());
        if args[0] == "schema" {
            assert_eq!(
                data["components"]["schemas"]["MarketplaceInput"]["required"],
                json!(["name"])
            );
            assert_eq!(data["command"]["id"], "create_marketplace");
        }
    }
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        cli().args(["completions", shell]).assert().success();
    }
    let output = cli()
        .args([
            "marketplaces",
            "create",
            "--body",
            "-",
            "--idempotency-key",
            "opaque-key",
            "--dry-run",
        ])
        .env("ADORN_API_ORIGIN", "invalid")
        .write_stdin(r#"{"name":"private","metadata":{"nested":"private"}}"#)
        .assert()
        .success();
    let preview = String::from_utf8_lossy(&output.get_output().stdout);
    assert!(!preview.contains("private") && !preview.contains("opaque-key"));
    assert!(preview.contains("Idempotency-Key") && preview.contains("metadata"));
}

#[tokio::test]
async fn malformed_inputs_and_conflicts_never_send_a_request() {
    let server = MockServer::start().await;
    for args in [
        &["marketplaces", "create", "--name", "Acme"][..],
        &["marketplaces", "list", "--limit", "101"],
        &[
            "--platform",
            "p_first",
            "marketplaces",
            "create",
            "--platform=p_second",
            "--name",
            "Demo",
            "--idempotency-key",
            "example",
            "--dry-run",
        ],
        &["marketplaces", "list", "--include-archived", "sometimes"],
        &["marketplaces", "get", "../api-keys"],
        &[
            "appearance",
            "update",
            "--marketplace-uid",
            "m_0123456789ABCDEFGHIJKL",
            "--default-font",
            r#"{"woff2":"data:image/png;base64,secret"}"#,
        ],
        &[
            "appearance",
            "update",
            "--marketplace-uid",
            "m_0123456789ABCDEFGHIJKL",
            "--display-font",
            r#"{"managedId":"inter","woff2":"data:font/woff2;base64,d09GMg=="}"#,
        ],
        &[
            "marketplaces",
            "create",
            "--body",
            "{}",
            "--idempotency-key",
            "x",
        ],
        &[
            "marketplaces",
            "create",
            "--body",
            r#"{"name":"secret"}"#,
            "--name",
            "secret",
            "--idempotency-key",
            "x",
        ],
        &[
            "marketplaces",
            "create",
            "--api-key-stdin",
            "--body",
            "-",
            "--idempotency-key",
            "x",
        ],
        &["marketplaces", "list", "--max-pages", "1"],
    ] {
        let result = at(&server).args(args).assert().failure();
        assert!(result.get_output().stdout.is_empty());
        let text = String::from_utf8_lossy(&result.get_output().stderr);
        assert!(!text.contains("dummy-credential") && !text.contains("secret"));
        assert!(serde_json::from_str::<Value>(&text).unwrap()["error"]["code"].is_string());
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn font_flags_change_and_reset_each_role_independently() {
    let server = MockServer::start().await;
    for (flag, field, selection) in [
        (
            "--default-font",
            "defaultFont",
            json!({"managedId":"inter"}),
        ),
        (
            "--display-font",
            "displayFont",
            json!({"woff2":"data:font/woff2;base64,d09GMg=="}),
        ),
        ("--default-font", "defaultFont", Value::Null),
        ("--display-font", "displayFont", Value::Null),
    ] {
        server.reset().await;
        Mock::given(method("PATCH"))
            .and(body_json(json!({(field):selection})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(1)
            .mount(&server)
            .await;
        at(&server)
            .args([
                "appearance",
                "update",
                "--marketplace-uid",
                "m_0123456789ABCDEFGHIJKL",
                flag,
                &selection.to_string(),
            ])
            .assert()
            .success();
    }
}

#[tokio::test]
async fn font_download_rejects_an_image_response() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(b"image".to_vec(), "image/png"))
        .expect(1)
        .mount(&server)
        .await;
    at(&server)
        .args([
            "appearance",
            "get-font",
            "--marketplace-uid",
            "m_0123456789ABCDEFGHIJKL",
            &format!("{}.woff2", "a".repeat(64)),
        ])
        .assert()
        .failure()
        .stdout("");
}

#[tokio::test]
async fn flags_round_trip_and_idempotent_replay_accepts_both_statuses() {
    let server = MockServer::start().await;
    let input = json!({"name":"Sample","metadata":{"a":[null,false,{"b":5}]}});
    for status in [201, 200] {
        server.reset().await;
        Mock::given(method("POST"))
            .and(path("/v1/marketplaces"))
            .and(header("Idempotency-Key", "replay"))
            .and(body_json(&input))
            .respond_with(ResponseTemplate::new(status).set_body_json(json!({"name":"Sample"})))
            .expect(1)
            .mount(&server)
            .await;
        at(&server)
            .args([
                "marketplaces",
                "create",
                "--name",
                "Sample",
                "--metadata",
                r#"{"a":[null,false,{"b":5}]}"#,
                "--idempotency-key",
                "replay",
            ])
            .assert()
            .success();
    }
}

#[tokio::test]
async fn pagination_keeps_filters_and_stops_on_repeat_or_limit() {
    let server = MockServer::start().await;
    let args = [
        "marketplaces",
        "list",
        "--all",
        "--search",
        "two & three",
        "--include-archived",
        "false",
    ];
    let page = json!({"items":[1],"nextCursor":"a&b+2","total":5});
    let end = json!({"items":[2],"nextCursor":null,"total":5});
    Mock::given(query_param("cursor", "a&b+2"))
        .and(query_param("search", "two & three"))
        .and(query_param("includeArchived", "false"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&end))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/v1/marketplaces"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&page))
        .expect(2)
        .mount(&server)
        .await;
    at(&server)
        .args(args)
        .assert()
        .success()
        .stdout(format!("{page}\n{end}\n"));
    at(&server)
        .args(args)
        .args(["--max-pages", "1"])
        .assert()
        .success()
        .stdout(format!("{page}\n"));
    server.verify().await;
    server.reset().await;
    Mock::given(path("/v1/marketplaces"))
        .respond_with(ResponseTemplate::new(200).set_body_json(page))
        .expect(2)
        .mount(&server)
        .await;
    at(&server).args(args).assert().failure();
}

#[tokio::test]
async fn errors_keep_request_details_without_replaying_writes_or_following_redirects() {
    let server = MockServer::start().await;
    for status in [408, 429, 307] {
        server.reset().await;
        Mock::given(method("POST")).and(path("/v1/marketplaces"))
            .respond_with(ResponseTemplate::new(status).insert_header("request-id","request42")
            .insert_header("Retry-After","12").insert_header("location","/v1/api-keys")
            .set_body_json(json!({"error":{"code":"failed","action":"Check state","issues":[{"path":"/name"}]}})))
            .expect(1).mount(&server).await;
        let result = at(&server)
            .args([
                "marketplaces",
                "create",
                "--name",
                "Something",
                "--idempotency-key",
                "stable",
            ])
            .assert()
            .failure();
        let reported: Value = serde_json::from_slice(&result.get_output().stderr).unwrap();
        assert_eq!(
            reported["error"],
            json!({"status":status,"requestId":"request42","retryAfter":12,"code":"failed","action":"Check state","issues":[{"path":"/name"}]})
        );
        assert!(result.get_output().stdout.is_empty());
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn private_output_is_reserved_before_issuing_a_key() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("credential");
    Mock::given(method("POST"))
        .and(path("/v1/api-keys"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"key":"only-copy"})))
        .expect(1)
        .mount(&server)
        .await;
    let args = [
        "api-keys",
        "create",
        "--output-file",
        output.to_str().unwrap(),
    ];
    let result = at(&server).args(args).assert().success();
    assert!(result.get_output().stdout.is_empty() && result.get_output().stderr.is_empty());
    at(&server).args(args).assert().failure();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            output.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert_eq!(
        fs::read_to_string(output).unwrap(),
        "{\"key\":\"only-copy\"}\n"
    );
}

#[test]
fn login_rejects_an_environment_key_that_would_override_the_approval() {
    let result = cli()
        .args(["auth", "login", "--no-browser"])
        .timeout(std::time::Duration::from_secs(4))
        .env("ADORN_API_KEY", "never-log-this-key")
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&result.get_output().stderr);
    assert!(stderr.contains("Unset ADORN_API_KEY"));
    assert!(!stderr.contains("never-log-this-key"));
}

#[test]
fn origin_overrides_are_paired_and_limited_to_loopback() {
    for (api, auth) in [
        (Some("http://localhost:8080"), None),
        (None, Some("http://auth.localhost:8080")),
        (
            Some("http://api.localhost.example.com"),
            Some("http://auth.localhost"),
        ),
        (Some("http://127.0.0.1/foo"), Some("http://localhost")),
        (Some("http://user@127.0.0.1"), Some("http://localhost")),
    ] {
        assert!(adorn_api::Client::new(api, auth).is_err());
    }
}
