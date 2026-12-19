use adorn_api::{Call, Input, Kind, Location, OPERATIONS, Operation};
use anyhow::{Context, Result, bail, ensure};
use clap::{Arg, ArgAction, ArgMatches, Command, ValueHint};
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read},
};

fn flag(name: &'static str, help: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .action(ArgAction::SetTrue)
        .help(help)
}

fn input_arg(input: &Input) -> Arg {
    let mut arg = Arg::new(input.flag).action(ArgAction::Set).help(input.help);
    if input.location == Location::Body && input.required {
        arg = arg.help(
            format!("Required with field flags. {}", input.help)
                .trim_end()
                .to_string(),
        );
    }
    if !input.positional {
        arg = arg.long(input.flag);
    }
    if input.location == Location::Body {
        arg = arg.conflicts_with("body");
        if input.required {
            arg = arg.required_unless_present("body");
        }
    } else {
        arg = arg.required(input.required);
    }
    if !input.values.is_empty() {
        arg = arg.value_parser(clap::builder::PossibleValuesParser::new(
            input.values.iter().copied(),
        ));
    } else {
        arg = match input.kind {
            Kind::Boolean => arg.value_parser(["true", "false"]),
            Kind::Integer | Kind::Number => arg.allow_negative_numbers(true).value_name("NUMBER"),
            Kind::Json => arg.value_name("JSON"),
            Kind::String => arg,
        };
    }
    arg
}

fn operation(op: &Operation) -> Command {
    let mut cmd = Command::new(op.name)
        .about(op.summary)
        .long_about(format!(
            "{}\n\n{}\n\n{} {}",
            op.summary, op.description, op.method, op.path
        ))
        .arg(flag(
            "dry-run",
            "Preview the request shape offline with values removed",
        ))
        .arg(
            Arg::new("output-file")
                .long("output-file")
                .value_name("PATH")
                .value_hint(ValueHint::FilePath)
                .help("Write to a new private file instead of stdout"),
        );
    if op.body {
        cmd = cmd.arg(
            Arg::new("body")
                .long("body")
                .value_name("JSON|@FILE|-")
                .required(!op.inputs.iter().any(|p| p.location == Location::Body))
                .help("Complete JSON object, @file, or - for stdin, instead of body flags"),
        );
    }
    if op.paged {
        cmd = cmd
            .arg(flag(
                "all",
                "Write complete pages as newline-delimited JSON",
            ))
            .arg(
                Arg::new("max-pages")
                    .long("max-pages")
                    .requires("all")
                    .value_parser(clap::value_parser!(u32).range(1..))
                    .help("Stop after this many pages"),
            );
    }
    if op.sensitive {
        cmd = cmd.after_help(
            "Contains a secret. Use --output-file or pipe stdout to a trusted program.",
        );
    }
    for input in op.inputs {
        cmd = cmd.arg(input_arg(input));
    }
    cmd
}

fn group_help(group: &str) -> &'static str {
    match group {
        "api-access" => "Configure integrations, access tokens and signing keys",
        "api-keys" => "Issue, recover or revoke administrator credentials",
        "appearance" => "Manage marketplace branding, images and fonts",
        "apps" => "Inspect registered apps, subscribers and suspensions",
        "catalog" => "Manage categories and published app placement",
        "connected-apps" => "Inspect or disconnect a customer’s apps",
        "customer-sign-in" => "Configure customer SSO and signing keys",
        "listing-reviews" => "Review reports and moderate marketplace content",
        "marketplace-domains" => "Verify and manage custom hostnames",
        "marketplaces" => "Create, list, edit or archive marketplaces",
        "payments" => "Manage sales settings, returns and statements",
        "platform" => "Inspect your account or open a management portal",
        "sending-domains" => "Configure marketplace email domains",
        "team" => "Manage members, invitations and reviewer groups",
        "workflows" => "Validate, save and publish submission workflows",
        _ => "",
    }
}

pub fn root() -> Command {
    let mut groups = BTreeMap::new();
    for op in OPERATIONS {
        let commands = groups.entry(op.group).or_insert_with(Vec::new);
        commands.push(operation(op));
    }
    let auth = Command::new("auth")
        .about("Manage browser approvals")
        .subcommand_required(true)
        .subcommand(
            Command::new("login")
                .about("Approve access to one platform")
                .arg(flag(
                    "no-browser",
                    "Print the URL and wait for approval without opening the browser",
                )),
        )
        .subcommand(Command::new("logout").about("Revoke the selected browser approval"));
    let mut root = Command::new("adorn")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Manage Adorn platforms and marketplaces")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .arg(
            Arg::new("platform")
                .long("platform")
                .global(true)
                .value_name("UID")
                .help("Use this platform for one command without switching"),
        )
        .arg(
            flag(
                "api-key-stdin",
                "Read the API key from stdin for this command",
            )
            .global(true),
        )
        .subcommand(auth)
        .subcommand(
            Command::new("switch")
                .about("List approvals or set the active platform")
                .arg(Arg::new("uid").value_name("PLATFORM_UID")),
        )
        .subcommand(Command::new("whoami").about("Verify the acting user, platform and credential"))
        .subcommand(
            Command::new("update")
                .about("Update this executable to the latest stable Adorn CLI")
                .arg(flag("check", "Check for updates without installing"))
                .arg(flag("json", "Print the update status as JSON")),
        )
        .subcommand(
            Command::new("commands")
                .about("List API commands offline")
                .arg(flag(
                    "json",
                    "Include machine-readable parameters and operation metadata",
                )),
        )
        .subcommand(
            Command::new("search")
                .about("Search command descriptions offline")
                .arg(Arg::new("query").required(true)),
        )
        .subcommand(
            Command::new("schema")
                .about("Print command inputs and the OpenAPI operation with referenced components")
                .arg(Arg::new("group").required(true))
                .arg(Arg::new("command").required(true)),
        )
        .subcommand(
            Command::new("completions")
                .about("Generate a shell completion script")
                .arg(
                    Arg::new("shell")
                        .required(true)
                        .value_parser(clap::value_parser!(clap_complete::Shell)),
                ),
        )
        .after_help(concat!(
            "Start with adorn auth login, then adorn whoami.\n",
            "Automation can supply ADORN_API_KEY or ADORN_ACCESS_TOKEN. Agent runs use ADORN_AGENT_SOCKET.\n",
            "Example: adorn marketplaces list --all"
        ));
    for (group, commands) in groups {
        root = root.subcommand(
            Command::new(group)
                .about(group_help(group))
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommands(commands),
        );
    }
    root
}

pub fn value<'a>(args: &'a ArgMatches, name: &str) -> Option<&'a str> {
    args.get_one::<String>(name).map(String::as_str)
}

fn parse_body(raw: &str, stdin_key: bool) -> Result<Value> {
    let content = if raw == "-" {
        ensure!(!stdin_key, "The API key and body cannot both use stdin");
        let mut data = String::new();
        io::stdin().read_to_string(&mut data)?;
        data
    } else if let Some(path) = raw.strip_prefix('@') {
        fs::read_to_string(path).context("Cannot read the request body file")?
    } else {
        raw.into()
    };
    serde_json::from_str(&content)
        .map_err(|e| anyhow::anyhow!("Invalid JSON at line {}, column {}", e.line(), e.column()))
}

pub fn prepare(op: &'static Operation, args: &ArgMatches) -> Result<Call> {
    let mut params = Map::new();
    let mut fields = Map::new();
    for input in op.inputs {
        let Some(raw) = value(args, input.flag) else {
            continue;
        };
        let item = match input.kind {
            Kind::String => Value::String(raw.into()),
            Kind::Boolean => json!(raw == "true"),
            Kind::Integer => json!(
                raw.parse::<i64>()
                    .with_context(|| format!("Expected an integer for --{}", input.flag))?
            ),
            Kind::Number | Kind::Json => serde_json::from_str(raw)
                .with_context(|| format!("Expected JSON for --{}", input.flag))?,
        };
        if input.location == Location::Body {
            fields.insert(input.wire.into(), item);
        } else {
            params.insert(input.wire.into(), item);
        }
    }
    let body = if !op.body {
        None
    } else if let Some(raw) = value(args, "body") {
        Some(parse_body(raw, args.get_flag("api-key-stdin"))?)
    } else if fields.is_empty() {
        bail!("Provide --body or one or more body fields")
    } else {
        Some(Value::Object(fields))
    };
    Ok(op.prepare(params, body)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_operation_has_help() {
        root().debug_assert();
        for op in OPERATIONS {
            let help = root()
                .try_get_matches_from(["adorn", op.group, op.name, "--help"])
                .unwrap_err();
            assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp);
            assert!(help.to_string().contains(op.summary));
        }
    }
}
