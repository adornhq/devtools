//! Adorn's platform contract and transport. Consumers supply the credential
//! explicitly, so browser login and local profile selection stay outside the client.
mod client;
mod generated;

pub use client::{ApiError, Client, Response, Session};
pub use generated::OPERATIONS;
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::sync::LazyLock;

static DOCUMENT: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../openapi/platform.json"))
        .expect("generated platform contract must be valid JSON")
});

#[derive(Debug, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum Location {
    Path,
    Query,
    Header,
    Body,
}

#[derive(Debug, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    String,
    Integer,
    Number,
    Boolean,
    Json,
}

#[derive(Debug, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Json,
    Empty,
    Image,
    Font,
}

#[derive(Debug, Serialize)]
pub struct Input {
    pub wire: &'static str,
    pub flag: &'static str,
    pub location: Location,
    pub kind: Kind,
    pub required: bool,
    pub positional: bool,
    pub values: &'static [&'static str],
    pub help: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Operation {
    pub group: &'static str,
    pub name: &'static str,
    pub id: &'static str,
    pub method: &'static str,
    pub path: &'static str,
    pub summary: &'static str,
    pub description: &'static str,
    pub read_only: bool,
    pub agent_access: &'static [&'static str],
    pub paged: bool,
    pub body: bool,
    pub sensitive: bool,
    pub statuses: &'static [u16],
    pub response: Format,
    pub inputs: &'static [Input],
}

impl Operation {
    pub fn find(group: &str, name: &str) -> Option<&'static Self> {
        OPERATIONS
            .iter()
            .find(|op| op.group == group && op.name == name)
    }

    fn contract(&self) -> &'static Value {
        &DOCUMENT["paths"][self.path][self.method.to_ascii_lowercase()]
    }

    /// Return one standalone operation, including its transitive schema and response references.
    pub fn schema(&self) -> Value {
        fn collect(value: &Value, components: &mut Value) {
            match value {
                Value::Object(fields) => {
                    if let Some(reference) = value["$ref"]
                        .as_str()
                        .and_then(|r| r.strip_prefix("#/components/"))
                        && let Some((kind, name)) = reference.split_once('/')
                        && components[kind][name].is_null()
                    {
                        let target = &DOCUMENT["components"][kind][name];
                        components[kind][name] = target.clone();
                        collect(target, components);
                    }
                    for child in fields.values() {
                        collect(child, components);
                    }
                }
                Value::Array(items) => {
                    for item in items {
                        collect(item, components);
                    }
                }
                _ => {}
            }
        }
        let mut components = json!({"securitySchemes":DOCUMENT["components"]["securitySchemes"]});
        collect(self.contract(), &mut components);
        json!({"command":self, "operation":self.contract(), "components":components})
    }

    /// Validate wire values, including raw JSON bodies. Do this before a caller
    /// consults the keychain or makes a request, including for offline dry runs.
    pub fn prepare(
        &'static self,
        params: Map<String, Value>,
        body: Option<Value>,
    ) -> Result<Call, ApiError> {
        let mut properties = Map::new();
        let mut required = vec![];
        for param in self.contract()["parameters"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let name = param["name"].as_str().ok_or(ApiError::Contract)?;
            properties.insert(name.to_owned(), param["schema"].clone());
            if param["required"] == true {
                required.push(name);
            }
        }
        if self.body {
            properties.insert(
                "body".into(),
                self.contract()["requestBody"]["content"]["application/json"]["schema"].clone(),
            );
            required.push("body");
        }
        let mut values = params;
        if let Some(body) = body {
            values.insert("body".into(), body);
        }
        let mut values = Value::Object(values);
        let schema = json!({"type":"object","additionalProperties":false,"properties":properties,
            "required":required,"components":{"schemas":DOCUMENT["components"]["schemas"]}});
        let validator = jsonschema::validator_for(&schema).map_err(|_| ApiError::Contract)?;
        if let Err(error) = validator.validate(&values) {
            // ValidationError's Display includes user-provided data.
            let field = error.instance_path().to_string();
            return Err(ApiError::Input(format!(
                "Invalid input at {}. Check adorn schema {} {} for required fields and constraints.",
                if field.is_empty() { "/" } else { &field },
                self.group,
                self.name
            )));
        }
        let body = values.as_object_mut().and_then(|v| v.remove("body"));
        let mut call = Call {
            operation: self,
            path: Vec::new(),
            query: Map::new(),
            headers: Map::new(),
            body,
        };
        for part in self.path.trim_start_matches('/').split('/') {
            let value = if let Some(key) = part.strip_prefix('{').and_then(|p| p.strip_suffix('}'))
            {
                values[key].as_str().ok_or(ApiError::Contract)?
            } else {
                part
            };
            if matches!(value, "" | "." | "..") {
                return Err(ApiError::Input("Invalid path segment".into()));
            }
            call.path.push(value.to_owned());
        }
        for input in self.inputs {
            if let Some(value) = values.get(input.wire) {
                match input.location {
                    Location::Query => {
                        call.query.insert(input.wire.to_owned(), value.clone());
                    }
                    Location::Header => {
                        call.headers.insert(input.wire.to_owned(), value.clone());
                    }
                    _ => {}
                }
            }
        }
        Ok(call)
    }
}

/// A validated operation with path segments kept separate until URL encoding.
pub struct Call {
    pub operation: &'static Operation,
    path: Vec<String>,
    query: Map<String, Value>,
    headers: Map<String, Value>,
    body: Option<Value>,
}

impl Call {
    pub fn cursor(&self) -> Option<&str> {
        self.query.get("cursor").and_then(Value::as_str)
    }

    pub fn advance(&mut self, cursor: &str) -> Result<(), ApiError> {
        if !self.operation.paged || cursor.is_empty() {
            return Err(ApiError::Contract);
        }
        self.query.insert("cursor".into(), cursor.into());
        Ok(())
    }

    pub fn preview(&self) -> Value {
        let op = self.operation;
        json!({"method":op.method,"path":op.path,"readOnly":op.read_only,"sensitiveResponse":op.sensitive,
            "query":self.query.keys().collect::<Vec<_>>(),"headers":self.headers.keys().collect::<Vec<_>>(),
            "body":self.body.as_ref().and_then(Value::as_object).map(|v|v.keys().collect::<Vec<_>>())})
    }
}
