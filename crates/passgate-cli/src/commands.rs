// SPDX-License-Identifier: GPL-3.0-or-later
//! Command implementations.

use std::collections::BTreeSet;
use std::io::{BufRead as _, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

use passgate_domain::refs::ItemRef;
use passgate_domain::{ItemKind, Policy, PolicyChange, SystemSound};
use passgate_proto::{FieldChange, NewItem, PolicyInfo, Request, ResolvePurpose, Response, SecretValue, paths};
use serde_json::json;
use zeroize::Zeroizing;

use crate::exit::Failure;
use crate::{AuditCmd, Cli, Command, EnvCmd, ItemCmd, PolicyCmd, VaultCmd, client, envfile, envimport};

/// `--type` values.
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum KindArg {
    /// Login item.
    Login,
    /// Secure note.
    Note,
    /// Custom item (secret text only, no login fields).
    Custom,
}

impl From<KindArg> for ItemKind {
    fn from(k: KindArg) -> Self {
        match k {
            KindArg::Login => ItemKind::Login,
            KindArg::Note => ItemKind::Note,
            KindArg::Custom => ItemKind::Custom,
        }
    }
}

fn parse_ref(s: &str, need_field: bool) -> Result<ItemRef, Failure> {
    let r = if need_field { ItemRef::parse_field(s) } else { ItemRef::parse(s) };
    r.map_err(|e| Failure::bad_request(format!("invalid reference: {e}")))
}

pub(crate) async fn call(socket: &Path, req: Request) -> Result<Response, Failure> {
    match client::call(socket, req).await? {
        Response::Error { code, message } => Err(Failure::from_response(code, message)),
        r => Ok(r),
    }
}

fn print_json(v: &serde_json::Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn print_policy(json_out: bool, p: &PolicyInfo) {
    if json_out {
        print_json(&policy_json(p));
    } else {
        println!("grant-ttl            {} s", p.grant_ttl_secs);
        println!("allow-run            {}", p.allow_run);
        println!("allow-writes         {}", p.allow_writes);
        println!("prompt-sound         {}", p.prompt_sound.map_or("off", |s| s.name()));
        match p.prompt_sound_repeat_secs {
            0 => println!("prompt-sound-repeat  once"),
            n => println!("prompt-sound-repeat  every {n} s"),
        }
    }
}

fn policy_json(p: &PolicyInfo) -> serde_json::Value {
    json!({
        "grant_ttl_secs": p.grant_ttl_secs, "allow_run": p.allow_run, "allow_writes": p.allow_writes,
        "prompt_sound": p.prompt_sound.map(SystemSound::name), "prompt_sound_repeat_secs": p.prompt_sound_repeat_secs,
    })
}

/// Writes a secret to stdout (the only place secrets go).
fn write_secret(value: &SecretValue, newline: bool) -> Result<(), Failure> {
    let mut out = std::io::stdout().lock();
    out.write_all(value.expose().as_bytes()).map_err(|e| Failure::error(e.to_string()))?;
    if newline {
        out.write_all(b"\n").map_err(|e| Failure::error(e.to_string()))?;
    }
    out.flush().map_err(|e| Failure::error(e.to_string()))
}

fn read_stdin_line() -> Result<SecretValue, Failure> {
    let mut line = Zeroizing::new(String::new());
    std::io::stdin().lock().read_line(&mut line).map_err(|e| Failure::error(format!("cannot read stdin: {e}")))?;
    Ok(SecretValue::new(line.trim_end_matches(['\r', '\n']).to_owned()))
}

/// Runs the parsed command line.
pub async fn run(cli: Cli) -> Result<(), Failure> {
    let socket = cli
        .socket
        .clone()
        .or_else(paths::default_socket)
        .ok_or_else(|| Failure::error("cannot determine socket path"))?;
    let j = cli.json;
    match cli.command {
        Command::Login => {
            call(&socket, Request::Login).await?;
            eprintln!("Logged in.");
        }
        Command::Logout => {
            call(&socket, Request::Logout).await?;
            eprintln!("Logged out; local data and key deleted.");
        }
        Command::Status => match call(&socket, Request::Status).await? {
            Response::Status(s) => {
                if j {
                    print_json(&json!({
                        "daemon_version": s.daemon_version, "backend": s.backend, "logged_in": s.logged_in,
                        "unlocked": s.unlocked, "grants": s.grants,
                        "policy": policy_json(&s.policy),
                    }));
                } else {
                    println!("daemon        pgated {} (verified)", s.daemon_version);
                    println!("backend       {}", s.backend);
                    println!("logged in     {}", s.logged_in);
                    println!("unlocked      {} ({} grant(s) alive)", s.unlocked, s.grants);
                    print_policy(false, &s.policy);
                }
            }
            r => return Err(Failure::unexpected(&r)),
        },
        Command::Vault(VaultCmd::List) => match call(&socket, Request::ListVaults).await? {
            Response::Vaults(vs) => {
                if j {
                    print_json(&json!(vs.iter().map(|v| json!({"id": v.id, "name": v.name})).collect::<Vec<_>>()));
                } else {
                    for v in &vs {
                        println!("{}", v.name);
                    }
                }
            }
            r => return Err(Failure::unexpected(&r)),
        },
        Command::Item(ItemCmd::List { vault }) => match call(&socket, Request::ListItems { vault }).await? {
            Response::Items(items) => {
                if j {
                    print_json(&json!(
                        items
                            .iter()
                            .map(|i| json!({"id": i.id, "vault": i.vault, "title": i.title, "type": i.kind}))
                            .collect::<Vec<_>>()
                    ));
                } else {
                    for i in &items {
                        println!("{}/{}\t{}", i.vault, i.title, i.kind);
                    }
                }
            }
            r => return Err(Failure::unexpected(&r)),
        },
        Command::Item(ItemCmd::View { reference, fields, reveal }) => {
            let reference = parse_ref(&reference, false)?;
            if reference.field().is_some() {
                return Err(Failure::bad_request("use pass://<vault>/<item> with --fields"));
            }
            match call(&socket, Request::ItemView { reference, fields }).await? {
                Response::Fields(fs) => {
                    let shown = |f: &passgate_proto::FieldValue| {
                        if f.secret && !reveal { "********".to_owned() } else { f.value.expose().to_owned() }
                    };
                    if j {
                        print_json(&json!(
                            fs.iter()
                                .map(|f| json!({"name": f.name, "secret": f.secret, "value": shown(f)}))
                                .collect::<Vec<_>>()
                        ));
                    } else {
                        for f in &fs {
                            println!("{}: {}", f.name, shown(f));
                        }
                    }
                }
                r => return Err(Failure::unexpected(&r)),
            }
        }
        Command::Get { reference, newline } => {
            let reference = parse_ref(&reference, true)?;
            match call(&socket, Request::Get { reference }).await? {
                Response::Value(v) => write_secret(&v, newline)?,
                r => return Err(Failure::unexpected(&r)),
            }
        }
        Command::Run { env_file, command } => return run_command(&socket, env_file.as_deref(), &command).await,
        Command::Inject { input, output, force } => {
            return inject(&socket, input.as_deref(), output.as_deref(), force).await;
        }
        Command::Item(ItemCmd::Create { vault, kind, title, username, url, password_stdin }) => {
            let kind = ItemKind::from(kind);
            let secret = if password_stdin { Some(read_stdin_line()?) } else { None };
            let (password, note) = match kind {
                ItemKind::Login => (secret, None),
                ItemKind::Note | ItemKind::Custom => (None, secret),
            };
            let item = NewItem { vault, kind, title, username, url, password, note, fields: vec![] };
            match call(&socket, Request::Create(item)).await? {
                Response::Created { id } => {
                    if j {
                        print_json(&json!({"id": id}));
                    } else {
                        eprintln!("Created item {id}.");
                    }
                }
                r => return Err(Failure::unexpected(&r)),
            }
        }
        Command::Item(ItemCmd::Edit { reference, set }) => {
            let reference = parse_ref(&reference, false)?;
            let mut changes = Vec::new();
            for s in set {
                let Some((field, "-")) = s.split_once('=') else {
                    return Err(Failure::bad_request(
                        "use --set FIELD=- and pass the value on stdin; values are never accepted as arguments",
                    ));
                };
                changes.push(FieldChange { field: field.to_owned(), value: read_stdin_line()? });
            }
            call(&socket, Request::Edit { reference, changes }).await?;
            eprintln!("Item updated.");
        }
        Command::Item(ItemCmd::Delete { reference }) => {
            let reference = parse_ref(&reference, false)?;
            call(&socket, Request::Delete { reference }).await?;
            eprintln!("Item moved to trash.");
        }
        Command::Policy(PolicyCmd::Show) => match call(&socket, Request::PolicyShow).await? {
            Response::Policy(p) => print_policy(j, &p),
            r => return Err(Failure::unexpected(&r)),
        },
        Command::Policy(PolicyCmd::Set { name, value }) => {
            let bool_of = |v: &str| v.parse::<bool>().map_err(|_| Failure::bad_request("expected true or false"));
            let change = match name.as_str() {
                "grant-ttl" => PolicyChange::GrantTtl(
                    value.parse().map_err(|_| Failure::bad_request("grant-ttl expects seconds (0..300)"))?,
                ),
                "allow-run" => PolicyChange::AllowRun(bool_of(&value)?),
                "allow-writes" => PolicyChange::AllowWrites(bool_of(&value)?),
                "prompt-sound" => PolicyChange::PromptSound(if value.eq_ignore_ascii_case("off") {
                    None
                } else {
                    Some(value.parse::<SystemSound>().map_err(|e| Failure::bad_request(format!("{e}; or off")))?)
                }),
                "prompt-sound-repeat" => {
                    let secs =
                        value.parse::<u64>().ok().filter(|s| Policy::default().with_prompt_sound_repeat(*s).is_ok());
                    PolicyChange::PromptSoundRepeat(
                        secs.ok_or_else(|| {
                            Failure::bad_request("prompt-sound-repeat expects 0 (once) or 5..55 seconds")
                        })?,
                    )
                }
                _ => {
                    return Err(Failure::bad_request(
                        "unknown setting; use grant-ttl, allow-run, allow-writes, prompt-sound or prompt-sound-repeat",
                    ));
                }
            };
            match call(&socket, Request::PolicySet(change)).await? {
                Response::Policy(p) => print_policy(j, &p),
                r => return Err(Failure::unexpected(&r)),
            }
        }
        Command::Env(EnvCmd::Import { file, vault, title, kind }) => {
            return envimport::command::run(&socket, &file, vault, title, kind.into()).await;
        }
        Command::Completions { .. } => unreachable!("handled in main before connecting"),
        Command::Audit(AuditCmd::Tail { n }) => match call(&socket, Request::AuditTail { n }).await? {
            Response::Audit(lines) => {
                if j {
                    print_json(&json!(lines));
                } else {
                    for l in &lines {
                        println!("{l}");
                    }
                }
            }
            r => return Err(Failure::unexpected(&r)),
        },
    }
    Ok(())
}

async fn resolve(
    socket: &Path,
    refs: BTreeSet<ItemRef>,
    purpose: ResolvePurpose,
) -> Result<Vec<passgate_proto::ResolvedValue>, Failure> {
    match call(socket, Request::Resolve { references: refs.into_iter().collect(), purpose }).await? {
        Response::Resolved(v) => Ok(v),
        r => Err(Failure::unexpected(&r)),
    }
}

async fn run_command(socket: &Path, env_file: Option<&Path>, command: &[String]) -> Result<(), Failure> {
    let mut vars: Vec<(String, String)> = std::env::vars().collect();
    if let Some(f) = env_file {
        let text =
            std::fs::read_to_string(f).map_err(|e| Failure::error(format!("cannot read {}: {e}", f.display())))?;
        vars.extend(envfile::parse(&text)?);
    }
    let mut refs = BTreeSet::new();
    let mut ref_vars = Vec::new();
    for (k, v) in &vars {
        if v.starts_with(passgate_domain::naming::REF_SCHEME) {
            let r = parse_ref(v, true).map_err(|f| Failure::bad_request(format!("{k}: {}", f.message)))?;
            refs.insert(r.clone());
            ref_vars.push((k.clone(), r));
        }
    }
    let program = command.first().ok_or_else(|| Failure::bad_request("missing command"))?;
    let mut cmd = std::process::Command::new(program);
    cmd.args(&command[1..])
        .env_clear()
        .envs(vars.iter().filter(|(_, v)| !v.starts_with(passgate_domain::naming::REF_SCHEME)).cloned());
    if !refs.is_empty() {
        let name = Path::new(program).file_name().map_or_else(|| program.clone(), |n| n.to_string_lossy().into_owned());
        let values = resolve(socket, refs, ResolvePurpose::Run { command: name }).await?;
        for (k, r) in ref_vars {
            let v = values
                .iter()
                .find(|x| x.reference == r)
                .ok_or_else(|| Failure::error("daemon did not resolve every reference"))?;
            cmd.env(k, v.value.expose());
        }
    }
    // exec replaces pgate: the child keeps pgate's pid, so its own pgate
    // calls have a different requester and get no grant.
    let err = cmd.exec();
    Err(Failure::error(format!("cannot run {program}: {err}")))
}

async fn inject(socket: &Path, input: Option<&Path>, output: Option<&Path>, force: bool) -> Result<(), Failure> {
    let template = if let Some(p) = input {
        std::fs::read_to_string(p).map_err(|e| Failure::error(format!("cannot read {}: {e}", p.display())))?
    } else {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s).map_err(|e| Failure::error(e.to_string()))?;
        s
    };
    let found = ItemRef::find_placeholders(&template)
        .map_err(|e| Failure::bad_request(format!("invalid reference in template: {e}")))?;
    if let Some(out) = output
        && out.exists()
        && !force
    {
        return Err(Failure::bad_request(format!("{} exists; use --force to overwrite", out.display())));
    }
    let mut rendered = Zeroizing::new(String::with_capacity(template.len()));
    if found.is_empty() {
        rendered.push_str(&template);
    } else {
        let refs = found.iter().map(|(_, r)| r.clone()).collect();
        let shown = output.map_or_else(|| "stdout".to_owned(), |p| absolute(p).display().to_string());
        let values = resolve(socket, refs, ResolvePurpose::Inject { output: shown }).await?;
        let mut last = 0;
        for (range, r) in &found {
            rendered.push_str(&template[last..range.start]);
            let v = values
                .iter()
                .find(|x| &x.reference == r)
                .ok_or_else(|| Failure::error("daemon did not resolve every reference"))?;
            rendered.push_str(v.value.expose());
            last = range.end;
        }
        rendered.push_str(&template[last..]);
    }
    match output {
        None => std::io::stdout().write_all(rendered.as_bytes()).map_err(|e| Failure::error(e.to_string())),
        Some(p) => {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).mode(0o600);
            if force {
                opts.create(true).truncate(true)
            } else {
                opts.create_new(true)
            };
            let mut f = opts.open(p).map_err(|e| Failure::error(format!("cannot write {}: {e}", p.display())))?;
            // An existing file keeps its old mode with --force; tighten it.
            std::fs::set_permissions(p, std::os::unix::fs::PermissionsExt::from_mode(0o600))
                .map_err(|e| Failure::error(e.to_string()))?;
            f.write_all(rendered.as_bytes()).map_err(|e| Failure::error(e.to_string()))
        }
    }
}

fn absolute(p: &Path) -> PathBuf {
    std::env::current_dir().map_or_else(|_| p.to_owned(), |d| d.join(p))
}
