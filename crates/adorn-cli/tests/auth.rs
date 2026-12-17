//! Exercise a real loopback listener and the installed command interface against a local issuer.
//! Credentials are confined to a fresh temporary directory. Never touch the user's OS keychain.
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use oauth2::{PkceCodeChallenge, PkceCodeVerifier};
use reqwest::{StatusCode, redirect};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn adorn(root: &Path, server: &MockServer) -> Command {
    let mut cli = Command::new(env!("CARGO_BIN_EXE_adorn"));
    cli.env("ADORN_CONFIG_DIR", root)
        .env_remove("ADORN_AGENT_SOCKET")
        .env_remove("ADORN_ACCESS_TOKEN")
        .env("ADORN_API_ORIGIN", server.uri())
        .env("ADORN_AUTH_ORIGIN", server.uri())
        .env("ADORN_CREDENTIAL_STORE", "file")
        .env_remove("ADORN_API_KEY");
    cli
}

struct Login(Child);
impl Drop for Login {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oauth_callback_checks_issuer_and_state_then_redeems_once_before_redirecting() {
    let root = tempfile::tempdir().unwrap();
    let server = MockServer::start().await;
    let identity = json!({"platformUid":"p1", "name":"Acme", "isSandbox":false, "credentialType":"oauth", "apiKeyId":null});
    Mock::given(method("POST")).and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token":"cli_test_token","expires_in":1800,"scope":"platform.admin","token_type":"Bearer"
        }))).expect(1).mount(&server).await;
    Mock::given(method("GET"))
        .and(path("/v1/platform"))
        .and(header("authorization", "Bearer cli_test_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(identity))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/revoke"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let browser = reqwest::Client::builder()
        .no_proxy()
        .redirect(redirect::Policy::none())
        .build()
        .unwrap();
    for approved in [false, true] {
        let mut login = Login(
            adorn(root.path(), &server)
                .args(["auth", "login", "--no-browser"])
                .stderr(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut stderr = BufReader::new(login.0.stderr.take().unwrap());
        let mut instructions = String::new();
        let url = loop {
            let mut line = String::new();
            assert!(stderr.read_line(&mut line).unwrap() > 0, "{instructions}");
            if let Ok(url) = Url::parse(line.trim()) {
                break url;
            }
            instructions.push_str(&line);
        };
        assert_eq!(url.path(), "/authorize");
        let params: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(params["response_type"], "code");
        assert_eq!(params["code_challenge_method"], "S256");
        assert_eq!(params["scope"], "platform.admin");
        assert_eq!(params["client_id"], "adorn-cli");
        let hash = format!("{:X}", Sha256::digest(params["code_challenge"].as_bytes()));
        assert!(instructions.contains(&format!("{}-{}", &hash[..4], &hash[4..8])));
        let callback = &params["redirect_uri"];
        assert!(callback.starts_with("http://127.0.0.1:"));
        assert!(callback.ends_with("/callback"));
        for (state, issuer) in [
            ("wrong", server.uri()),
            (
                params["state"].as_str(),
                "https://unexpected.invalid".into(),
            ),
        ] {
            let response = browser
                .get(callback)
                .query(&[("state", state), ("iss", &issuer), ("code", "invalid")])
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        let outcome = if approved {
            ("code", "short_lived_code")
        } else {
            ("error", "access_denied")
        };
        let reply = browser
            .get(callback)
            .query(&[
                ("state", params["state"].as_str()),
                ("iss", &server.uri()),
                outcome,
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), StatusCode::SEE_OTHER);
        assert_eq!(reply.headers()["referrer-policy"], "no-referrer");
        let result = if approved { "success" } else { "denied" };
        assert_eq!(
            reply.headers()["location"],
            format!("{}/cli/complete?result={result}", server.uri())
        );
        let status = login.0.wait().unwrap();
        stderr.read_to_string(&mut instructions).unwrap();
        assert_eq!(status.success(), approved, "{instructions}");
        assert!(!instructions.contains("cli_test_token"));
        if !approved {
            continue;
        }
        assert!(instructions.contains("plaintext"));
        let output: Value = serde_json::from_reader(login.0.stdout.take().unwrap()).unwrap();
        assert_eq!(output["platformUid"], "p1");
        assert!(!output.to_string().contains("cli_test_token"));
        let requests = server.received_requests().await.unwrap();
        let form: HashMap<_, _> = url::form_urlencoded::parse(&requests[0].body)
            .into_owned()
            .collect();
        assert_eq!(form["redirect_uri"], *callback);
        assert_eq!(form["code"], "short_lived_code");
        let verifier = PkceCodeVerifier::new(form["code_verifier"].clone());
        assert_eq!(
            PkceCodeChallenge::from_code_verifier_sha256(&verifier).as_str(),
            params["code_challenge"]
        );
    }
    let run = |args: &[&str]| adorn(root.path(), &server).args(args).output().unwrap();
    assert!(run(&["whoami"]).status.success());
    assert!(!run(&["--platform", "missing", "whoami"]).status.success());
    assert!(run(&["auth", "logout"]).status.success());
    assert!(!run(&["whoami"]).status.success());
    let requests = server.received_requests().await.unwrap();
    let revoke: HashMap<_, _> = url::form_urlencoded::parse(&requests.last().unwrap().body)
        .into_owned()
        .collect();
    assert_eq!(revoke["token"], "cli_test_token");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdin_and_env_keys_are_exclusive_and_platform_mismatch_stops_before_a_write() {
    let root = tempfile::tempdir().unwrap();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/platform"))
        .and(header("authorization", "Bearer dummy_key"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"platformUid":"p1","credentialType":"apiKey"})),
        )
        .expect(2)
        .mount(&server)
        .await;
    let output = adorn(root.path(), &server)
        .env("ADORN_API_KEY", "dummy_key")
        .args([
            "--platform",
            "other",
            "platform",
            "rename",
            "--name",
            "Acme",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(!error.contains("dummy_key"));
    assert!(error.contains("different platform"), "{error}");
    for env in ["dummy_key", ""] {
        let mut child = adorn(root.path(), &server)
            .env("ADORN_API_KEY", env)
            .args(["whoami", "--api-key-stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"dummy_key\n")
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.success(), env.is_empty());
        assert!(
            !String::from_utf8(output.stderr)
                .unwrap()
                .contains("dummy_key")
        );
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}
