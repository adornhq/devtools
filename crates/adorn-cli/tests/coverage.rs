//! Exercise the compiled binary against the independent OpenAPI snapshot. A generator
//! bug that drops or renames an input must not also change the test's expectations.
use std::{collections::BTreeSet, process::Command};

use adorn_api::OPERATIONS;
use serde_json::{Value, json};
use wiremock::{Mock, MockServer, Request, ResponseTemplate, matchers::any};

const SPEC: &str = include_str!("../../../openapi/platform.json");
const IDEMPOTENCY: &str = "7ecb477d-3ce0-4908-9f1d-a215d40fd200";

fn body(schema: &str) -> Value {
    match schema {
        "GroupCommand" => json!({"kind":"create","name":"Security"}),
        "NewInvitation" => json!({
            "email":"ada+admin@example.test","role":"admin","groups":["pg_0123456789ABCDEFGHIJKL"]
        }),
        "MarketplaceInput" => json!({
            "name":"Research & Design",
            "metadata":{"flags":[false,null,{"note":"☃"}],"project.id":"001"}
        }),
        "MarketplacePatch" => json!({"metadata":{}}),
        "ChangeApiAccess" => json!({
            "audience":"https://api.example.test/v2",
            "scopes":[{"key":"invoice.read","description":"View invoices","enabled":false}]
        }),
        "RotateSigningKey" => json!({"expectedKid":"key-1"}),
        "Suspension" => json!({"suspended":false}),
        "BrandingUpdate" => json!({
            "accentColor":"#005522","logoHref":null,"font":{"woff2":"data:font/woff2;base64,d09GMg=="}
        }),
        "CategoryCommand" => json!({"kind":"create","name":"Analytics","parentUid":null}),
        "ChangeCustomerSso" => json!({
            "enabled":true,"customerKind":"organization","appManagement":"everyone",
            "jwt":{"loginUrl":"https://example.test/login"}
        }),
        "CreateCustomerSsoKey" => json!({"algorithm":"RS256"}),
        "PublisherCommand" => json!({
            "kind":"external","partnerUid":"pa_0123456789ABCDEFGHIJKL",
            "appUid":"a_0123456789ABCDEFGHIJKL","typeKey":"external",
            "name":"Ledger Sync","externalUrl":"https://ledger.example/setup"
        }),
        "Storefront" => json!({"revision":1,"sections":[
            {"kind":"search","label":"Find an integration"},
            {"kind":"featured","title":"Featured","apps":["a_0123456789ABCDEFGHIJKL"]}
        ]}),
        "ConfigureIntegrations" => json!({"mode":"separate","allowUnlistedApps":false}),
        "ModerateReviewCase" => json!({"action":"hide","version":2}),
        "ModerateReviewContent" => json!({
            "target":"reply","action":"restore","revision":5,"withdrawn":false,"version":2
        }),
        "ReviewSetting" => json!({"enabled":false}),
        "Placements" => json!({"categoryUids":["cat_0123456789ABCDEFGHIJKL"]}),
        "WorkflowProposal" => json!({"expectedVersion":0,"definition":{
            "name":"App submission","enabledOptionalFields":["app_categories"],
            "rules":{
                "appTypes":[{"key":"external","name":"External setup","installation":"external"}],
                "publicFields":[],
                "reviews":[{"change":"first_listing","appTypeKey":"external","approvers":["wa_0123456789ABCDEFGHIJKL"]}]
            },
            "steps":[
                {"kind":"form","uid":"ws_0123456789ABCDEFGHIJKL","name":"Details","questions":[
                    {"inputType":"email","uid":"wq_0123456789ABCDEFGHIJKL","prompt":"Email","required":false}
                ]},
                {"kind":"approval","uid":"ws_0123456789ABCDEFGHIJKM","name":"Review","approvers":[
                    {"uid":"wa_0123456789ABCDEFGHIJKL","name":"Legal",
                     "personUid":"pp_0123456789ABCDEFGHIJKL","groupUid":null}
                ]}
            ]
        }}),
        "RoleChange" => json!({"role":"member"}),
        "MarketplaceBilling" => json!({"policy":"both","version":0}),
        "ChangeMonetization" => {
            json!({"commissionPercent":10,"salesOpen":false,"acceptedPolicyVersion":1})
        }
        "PlatformDisplayName" => json!({"name":"Engine Works"}),
        other => panic!("Add a request fixture for {other}"),
    }
}

fn parameter<'a>(param: &'a Value, image_kind: &'a str) -> &'a str {
    match param["name"].as_str().unwrap() {
        "Idempotency-Key" => IDEMPOTENCY,
        "keyId" | "invitationId" => "9007199254740993",
        "cursor" if param["schema"]["$ref"] == "#/components/schemas/Email" => {
            "ada+dev@example.test"
        }
        "cursor" => "987654321",
        "limit" => "37",
        "updatedSince" => "2026-10-13T16:07:11+02:00",
        "search" => "Design / R&D + 50% #é",
        "includeArchived" => "false",
        "customerExternalId" => "tenant/1?team=a&project=+23",
        "target" => "reply",
        "environment" => "sandbox",
        "kind" => image_kind,
        "file" => "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.woff2",
        name => param["schema"]["examples"][0]
            .as_str()
            .unwrap_or_else(|| panic!("Missing sample value for {name}")),
    }
}

fn flag(name: &str) -> String {
    let mut flag = String::from("--");
    for ch in name.chars() {
        if ch.is_ascii_uppercase() && !flag.ends_with('-') {
            flag.push('-');
        }
        flag.push(ch.to_ascii_lowercase());
    }
    flag
}

struct Case {
    args: Vec<String>,
    path: String,
    query: Vec<(String, String)>,
    idempotency: Option<&'static str>,
    body: Option<Value>,
}

impl Case {
    fn new(path: &str, operation: &Value, image_kind: &str) -> Self {
        let group = operation["x-forge-group-name"].as_str().unwrap();
        let name = operation["x-forge-method-name"].as_str().unwrap();
        let mut args = vec![group.to_owned(), name.to_owned()];
        let mut query = Vec::new();
        let mut target = path.to_owned();
        let mut idempotency = None;
        for param in operation["parameters"].as_array().into_iter().flatten() {
            let key = param["name"].as_str().unwrap();
            let value = parameter(param, image_kind);
            let placeholder = format!("{{{key}}}");
            if !(path.ends_with(&placeholder) || group == "marketplaces" && key == "marketplaceUid")
            {
                args.push(flag(key));
            }
            args.push(value.to_owned());
            match param["in"].as_str().unwrap() {
                "path" => target = target.replace(&placeholder, value),
                "query" => query.push((key.to_owned(), value.to_owned())),
                "header" => {
                    assert_eq!(key, "Idempotency-Key");
                    idempotency = Some(IDEMPOTENCY);
                }
                other => panic!("Unsupported parameter location {other}"),
            }
        }
        query.sort();
        let body = operation.get("requestBody").map(|request| {
            let reference = request["content"]["application/json"]["schema"]["$ref"]
                .as_str()
                .unwrap();
            let schema = reference.strip_prefix("#/components/schemas/").unwrap();
            let sample = body(schema);
            // Discriminated unions and explicit nulls need an intact JSON document.
            if matches!(
                schema,
                "CategoryCommand" | "GroupCommand" | "BrandingUpdate" | "PublisherCommand"
            ) {
                args.extend(["--body".into(), sample.to_string()]);
            } else {
                for (key, value) in sample.as_object().unwrap() {
                    args.push(flag(key));
                    args.push(
                        value
                            .as_str()
                            .map_or_else(|| value.to_string(), str::to_owned),
                    );
                }
            }
            sample
        });
        Self {
            args,
            path: target,
            query,
            idempotency,
            body,
        }
    }

    fn check(&self, method: &str, request: &Request) {
        assert_eq!(
            request.method.as_str(),
            method.to_ascii_uppercase(),
            "{:?}",
            self.args
        );
        assert_eq!(request.url.path(), self.path);
        let mut actual: Vec<_> = request.url.query_pairs().into_owned().collect();
        actual.sort();
        assert_eq!(actual, self.query, "{}", self.path);
        assert_eq!(request.headers["authorization"], "Bearer coverage-token");
        assert_eq!(
            request
                .headers
                .get("idempotency-key")
                .map(|v| v.to_str().unwrap()),
            self.idempotency
        );
        if let Some(expected) = &self.body {
            assert_eq!(request.headers["content-type"], "application/json");
            assert_eq!(
                &request.body_json::<Value>().unwrap(),
                expected,
                "{}",
                self.path
            );
        } else {
            assert!(request.body.is_empty(), "{}", self.path);
        }
    }
}

fn successes(operation: &Value) -> Vec<(u16, &str)> {
    let mut responses = Vec::new();
    for (code, response) in operation["responses"].as_object().unwrap() {
        if !code.starts_with('2') {
            continue;
        }
        let status = code.parse().unwrap();
        if status == 204 {
            responses.push((status, ""));
        } else {
            for mime in response["content"].as_object().unwrap().keys() {
                responses.push((status, mime.as_str()));
            }
        }
    }
    responses
}

// Response sentinels exercise the transport, independent of the API's response data.
async fn exercise(
    server: &MockServer,
    config: &tempfile::TempDir,
    method: &str,
    case: &Case,
    status: u16,
    mime: &str,
) {
    let template = ResponseTemplate::new(status);
    let json = json!({"items":[false,null,{"status":status}]});
    let binary = b"\x00\xff\x01binary\n";
    let reply = match mime {
        "application/json" => template.set_body_json(&json),
        "image/png" | "image/jpeg" | "font/woff2" => template.set_body_raw(binary.to_vec(), mime),
        "" if status == 204 => template,
        _ => panic!("Unhandled response {status} {mime} for {}", case.path),
    };
    Mock::given(any()).respond_with(reply).mount(server).await;
    let output = Command::new(env!("CARGO_BIN_EXE_adorn"))
        .args(&case.args)
        .env("ADORN_CONFIG_DIR", config.path())
        .env_remove("ADORN_AGENT_SOCKET")
        .env_remove("ADORN_ACCESS_TOKEN")
        .env("ADORN_API_ORIGIN", server.uri())
        .env("ADORN_AUTH_ORIGIN", server.uri())
        .env("ADORN_API_KEY", "coverage-token")
        .output()
        .unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{:?}: {}",
        case.args,
        String::from_utf8_lossy(&output.stderr)
    );
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1, "{:?}", case.args);
    case.check(method, &requests[0]);
    match mime {
        "application/json" => assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            json
        ),
        "" => assert!(output.stdout.is_empty(), "{:?}", case.args),
        _ => assert_eq!(output.stdout, binary),
    }
    server.reset().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_platform_operation_round_trips_through_the_binary() {
    let document: Value = serde_json::from_str(SPEC).unwrap();
    let server = MockServer::start().await;
    let config = tempfile::tempdir().unwrap();
    let mut ids = BTreeSet::new();
    let mut bodies = 0;
    for (path, methods) in document["paths"].as_object().unwrap() {
        for (method, op) in methods.as_object().unwrap() {
            let id = op["operationId"].as_str().unwrap();
            assert!(ids.insert(id), "duplicate operation {id}");
            let descriptor = OPERATIONS.iter().find(|entry| entry.id == id).unwrap();
            assert_eq!(
                json!(descriptor.agent_access),
                op["x-adorned-agent-access"],
                "{id}"
            );
            bodies += usize::from(op.get("requestBody").is_some());
            let responses = successes(op);
            assert!(!responses.is_empty(), "No success response for {id}");
            for (status, mime) in responses {
                let image_kind = if mime == "image/jpeg" { "logo" } else { "icon" };
                let case = Case::new(path, op, image_kind);
                exercise(&server, &config, method, &case, status, mime).await;
            }
        }
    }
    assert_eq!(bodies, 25);
    assert_eq!(ids.len(), 76);
    assert_eq!(ids, OPERATIONS.iter().map(|op| op.id).collect());
    assert_eq!(ids.len(), OPERATIONS.len());
}
