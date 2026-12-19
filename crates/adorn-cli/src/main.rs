mod auth;
mod commands;
mod private_file;
mod update;

use adorn_api::{ApiError, Format, OPERATIONS, Operation, Response};
use anyhow::{Context, Result, bail, ensure};
use clap::{ArgMatches, error::ErrorKind};
use commands::value;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    env,
    fs::OpenOptions,
    io::{self, IsTerminal, Write},
    process::ExitCode,
};

fn main() -> ExitCode {
    if env::args_os().len() == 1 {
        let _ = commands::root().print_help();
        return ExitCode::SUCCESS;
    }
    // Clap merges global arguments across subcommands, so a second target at
    // a deeper level could otherwise silently override one set by a wrapper.
    if env::args_os()
        .skip(1)
        .take_while(|arg| arg != "--")
        .filter(|arg| arg == "--platform" || arg.as_encoded_bytes().starts_with(b"--platform="))
        .count()
        > 1
    {
        eprintln!(
            "{}",
            json!({"error":{"code":"invalid_arguments","message":"Select only one --platform per command."}})
        );
        return ExitCode::from(2);
    }
    let args = match commands::root().try_get_matches() {
        Ok(args) => args,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            let _ = error.print();
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            // Never echo a malformed value (possibly a secret) from the command line.
            let message = match error.kind() {
                ErrorKind::MissingRequiredArgument
                | ErrorKind::MissingSubcommand
                | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => error.to_string(),
                _ => format!("{}. Use --help to check accepted arguments.", error.kind()),
            };
            eprintln!(
                "{}",
                json!({"error":{"code":"invalid_arguments","message":message}})
            );
            return ExitCode::from(2);
        }
    };
    let result = run(&args);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let detail = match error.downcast_ref::<ApiError>() {
                Some(ApiError::Http { detail, .. }) => detail.clone(),
                Some(ApiError::Input(message)) => json!({"code":"invalid_input","message":message}),
                _ => json!({"code":"cli_error","message":error.to_string()}),
            };
            eprintln!("{}", json!({"error":detail}));
            ExitCode::FAILURE
        }
    }
}

fn write_json(mut out: impl Write, value: impl serde::Serialize) -> Result<()> {
    serde_json::to_writer(&mut out, &value)?;
    writeln!(out)?;
    Ok(())
}

fn run(args: &ArgMatches) -> Result<()> {
    let (command, sub) = args.subcommand().context("Choose a command")?;
    let platform = value(args, "platform");
    let stdin_key = args.get_flag("api-key-stdin");
    let output = io::stdout();
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    };
    match command {
        "update" => {
            ensure!(
                platform.is_none() && !stdin_key,
                "Updates do not use --platform or --api-key-stdin"
            );
            ensure!(
                env::var_os("ADORN_AGENT_SOCKET").is_none(),
                "Updates are unavailable with ADORN_AGENT_SOCKET"
            );
            runtime()?.block_on(update::run(sub.get_flag("check"), sub.get_flag("json")))
        }
        "commands" if sub.get_flag("json") => write_json(output, OPERATIONS),
        "commands" => {
            for op in OPERATIONS {
                writeln!(&output, "{} {}\t{}", op.group, op.name, op.summary)?;
            }
            Ok(())
        }
        "search" => {
            let query = value(sub, "query").unwrap_or_default().to_lowercase();
            let results = OPERATIONS
                .iter()
                .filter(|op| {
                    let text = format!(
                        "{} {} {} {} {}",
                        op.group, op.name, op.summary, op.description, op.path
                    )
                    .to_lowercase();
                    query.split_whitespace().all(|word| text.contains(word))
                })
                .map(|op| json!({"group":op.group,"name":op.name,"summary":op.summary}))
                .collect::<Vec<_>>();
            write_json(output, results)
        }
        "schema" => {
            let op = Operation::find(value(sub, "group").unwrap(), value(sub, "command").unwrap())
                .context("Unknown operation. Run adorn commands to find its name.")?;
            write_json(output, op.schema())
        }
        "completions" => {
            let shell = sub.get_one::<clap_complete::Shell>("shell").unwrap();
            clap_complete::generate(*shell, &mut commands::root(), "adorn", &mut output.lock());
            Ok(())
        }
        "switch" => {
            ensure!(
                platform.is_none() && !stdin_key,
                "Use adorn switch [PLATFORM_UID] to select an approved platform"
            );
            write_json(
                output,
                auth::switch(&auth::account_client()?, value(sub, "uid"))?,
            )
        }
        "auth" => {
            ensure!(!stdin_key, "API keys cannot be used to manage OAuth grants");
            let result = match sub.subcommand() {
                Some(("login", login)) => {
                    ensure!(platform.is_none(), "Choose the platform in the browser");
                    runtime()?.block_on(auth::login(
                        &auth::account_client()?,
                        login.get_flag("no-browser"),
                    ))?
                }
                Some(("logout", _)) => {
                    runtime()?.block_on(auth::logout(&auth::account_client()?, platform))?
                }
                _ => bail!("Choose login or logout"),
            };
            write_json(output, result)
        }
        "whoami" => write_json(
            output,
            runtime()?.block_on(auth::whoami(platform, stdin_key))?,
        ),
        group => {
            let (name, fields) = sub.subcommand().context("Choose an operation")?;
            let op = Operation::find(group, name).context("Unknown operation")?;
            let call = commands::prepare(op, fields)?;
            if fields.get_flag("dry-run") {
                return write_json(output, call.preview());
            }
            runtime()?.block_on(send(call, fields, platform, stdin_key))
        }
    }
}

fn destination(path: Option<&str>, op: &Operation) -> Result<Box<dyn Write>> {
    if let Some(path) = path.filter(|s| *s != "-") {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(path)
            .context("Cannot create output file. Choose a new writable path.")?;
        private_file::protect(&file, path.as_ref())?;
        return Ok(Box::new(file));
    }
    ensure!(
        !(op.sensitive || matches!(op.response, Format::Image | Format::Font))
            || !io::stdout().is_terminal(),
        "This response contains a secret or binary data. Choose --output-file PATH or pipe stdout to a trusted program."
    );
    Ok(Box::new(io::stdout()))
}

async fn send(
    mut call: adorn_api::Call,
    fields: &ArgMatches,
    platform: Option<&str>,
    stdin_key: bool,
) -> Result<()> {
    let op = call.operation;
    let all = op.paged && fields.get_flag("all");
    let limit = if all {
        fields
            .get_one::<u32>("max-pages")
            .copied()
            .unwrap_or(u32::MAX)
    } else {
        1
    };
    let mut seen = HashSet::new();
    if let Some(cursor) = call.cursor() {
        seen.insert(cursor.to_string());
    }
    let session = auth::session(platform, stdin_key).await?;
    // Reserve a safe destination before any write. One-time secrets cannot be recovered.
    let mut out = destination(value(fields, "output-file"), op)?;
    for page in 1..=limit {
        match session.execute(&call).await? {
            Response::Empty => break,
            Response::Image(bytes) | Response::Font(bytes) => {
                out.write_all(&bytes)?;
                break;
            }
            Response::Json(value) => {
                write_json(&mut out, &value)?;
                out.flush()?;
                if page == limit {
                    break;
                }
                match value.get("nextCursor") {
                    Some(Value::Null) => break,
                    Some(Value::String(next)) => {
                        ensure!(
                            seen.insert(next.clone()),
                            "Pagination stopped because the API repeated a cursor"
                        );
                        call.advance(next)?;
                    }
                    _ => bail!("Paginated response is missing a valid nextCursor"),
                }
            }
        }
    }
    out.flush()?;
    Ok(())
}
