use crate::cli::{MeshCmd, MeshCommandCmd, MeshFleetCmd, MeshGatewayCmd, MeshPeerArgs};
use crate::config::Config;
use crate::home::A2aHome;
use crate::mesh::{
    enroll_ledger::{enroll_conflict, enrollment_epoch, EnrollLedger, LedgerEntry},
    command_grants::CommandGrants,
    directive::{self, Directive, DirectiveClass},
    feed,
    notes::{self, RosterRow},
    presence,
    registry::{
        open_registry, read_registry_env, reader_roots, registry_env_path, staleness,
        write_registry_env, GatewayRow, Registry, RegistryHandle,
        DEFAULT_REGISTRY_HEARTBEAT_SECS,
    },
    rotation::{
        self, RotationEvidence, RotationPhase, RotationState, RotationStatus, SoakState,
    },
    row_mark::RowMarkStore,
    row_sig::{
        endpoint_conflicts, row_flags, RowFlag, RowVerdict, RowVerifyCfg, StoredRowColumns,
    },
    render::escape_untrusted,
    scan_or_refuse, FeedEntry, Note, PeerId, Provider, STATUS_MAX_BYTES,
};
use crate::output::{AppError, ExitCode, Outcome};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

const FEED_FOLLOW_POLL: Duration = Duration::from_secs(1);

pub fn run(
    home: &A2aHome,
    cfg: &Config,
    home_arg: Option<&Path>,
    cmd: &MeshCmd,
    json_mode: bool,
    quiet: bool,
) -> Result<Outcome, AppError> {
    match cmd {
        MeshCmd::Register(args) => {
            register(home, &peer_id(home, args)?)?;
            Ok(Outcome::from(Value::Null))
        }
        MeshCmd::Heartbeat {
            peer,
            working_on,
            cwd,
        } => {
            let id = peer_id(home, peer)?;
            let mut p = load_or_register(home, &id)?;
            p.last_seen = Utc::now();
            p.retired = false;
            if let Some(working_on) = working_on {
                p.working_on = Some(working_on.clone());
            }
            if let Some(cwd) = cwd {
                p.cwd = Some(cwd.to_string_lossy().into_owned());
            }
            save_presence_change(home, &mut p)?;
            Ok(Outcome::from(Value::Null))
        }
        MeshCmd::Retire(args) => {
            let id = peer_id(home, args)?;
            let mut p = load_or_register(home, &id)?;
            p.last_seen = Utc::now();
            p.retired = true;
            save_presence_change(home, &mut p)?;
            Ok(Outcome::from(Value::Null))
        }
        MeshCmd::Status { peer, text } => {
            let id = peer_id(home, peer)?;
            let mut text = text.clone();
            if text == "-" {
                text.clear();
                std::io::stdin().read_to_string(&mut text).map_err(|e| {
                    AppError::new("IO", ExitCode::Internal, format!("reading stdin: {e}"))
                })?;
            }
            refuse_status(&text)?;
            let mut p = load_or_register(home, &id)?;
            p.last_seen = Utc::now();
            p.retired = false;
            p.status = if text.is_empty() { None } else { Some(text) };
            save_presence_change(home, &mut p)?;
            Ok(Outcome::from(Value::Null))
        }
        MeshCmd::Post {
            peer,
            text,
            message_file,
            ref_beads,
            ref_worker,
        } => {
            let id = peer_id(home, peer)?;
            let text = post_text(text.as_deref(), message_file.as_deref())?;
            feed::validate_post_text(&text)?;
            let mut p = load_or_register(home, &id)?;
            p.last_seen = Utc::now();
            p.retired = false;
            save_presence_change(home, &mut p)?;
            let seq = feed::post(home, cfg, &id, &text, refs(ref_beads, ref_worker))?;
            Ok(Outcome::from(json!(seq)))
        }
        MeshCmd::Feed {
            since,
            json,
            follow,
        } => {
            if *follow {
                follow_feed(home, since.unwrap_or(0), json_mode || *json)?;
                std::process::exit(0);
            }
            let entries = feed::read(home, since.unwrap_or(0))?;
            if json_mode || *json {
                let value = serde_json::to_value(entries).map_err(|e| {
                    AppError::new("DATA", ExitCode::Internal, format!("serializing feed: {e}"))
                })?;
                return Ok(Outcome::from(crate::commands::tail::redact_value(&value)));
            }
            if entries.is_empty() {
                return Ok(Outcome::from(Value::Null));
            }
            Ok(Outcome::from(Value::String(human_feed(&entries))))
        }
        MeshCmd::Note {
            peer,
            target,
            stdin,
            message_file,
            ref_beads,
            ref_worker,
        } => {
            let from = peer_id(home, peer)?;
            let text = note_text(stdin.as_deref(), message_file.as_deref())?;
            let target = notes::resolve_target(home, cfg, target)?;
            notes::write_note(
                home,
                cfg,
                &from,
                &target,
                &text,
                refs(ref_beads, ref_worker),
            )?;
            if !quiet {
                if let Some(state) = notes::target_warning(home, &target)? {
                    eprintln!(
                        "a2a: warning: peer {} is {state} — the note will wait",
                        notes::target_peer(&target)
                    );
                }
            }
            Ok(Outcome::from(Value::Null))
        }
        MeshCmd::Inbox {
            peer,
            json,
            consume,
        } => {
            let id = peer_id(home, peer)?;
            let rows = notes::unread(home, &id)?;
            let files = rows.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>();
            let notes_only = rows.into_iter().map(|(_, n)| n).collect::<Vec<_>>();
            if *consume {
                notes::consume(home, &id, &files)?;
            }
            if json_mode || *json {
                let value = serde_json::to_value(notes_only).map_err(|e| {
                    AppError::new(
                        "DATA",
                        ExitCode::Internal,
                        format!("serializing inbox: {e}"),
                    )
                })?;
                return Ok(Outcome::from(crate::commands::tail::redact_value(&value)));
            }
            if notes_only.is_empty() {
                return Ok(Outcome::from(Value::Null));
            }
            Ok(Outcome::from(Value::String(human_notes(&notes_only))))
        }
        MeshCmd::Roster { json } => {
            let rows = notes::roster(home, cfg, Utc::now())?;
            if json_mode || *json {
                let value = serde_json::to_value(rows).map_err(|e| {
                    AppError::new(
                        "DATA",
                        ExitCode::Internal,
                        format!("serializing roster: {e}"),
                    )
                })?;
                return Ok(Outcome::from(crate::commands::tail::redact_value(&value)));
            }
            if rows.is_empty() {
                return Ok(Outcome::from(Value::Null));
            }
            Ok(Outcome::from(Value::String(human_roster(&rows))))
        }
        MeshCmd::Inject { peer, json } => {
            let id = peer_id(home, peer)?;
            let Some(block) = notes::inject(home, cfg, &id, Utc::now())? else {
                return Ok(Outcome::from(Value::Null));
            };
            if json_mode || *json {
                return Ok(Outcome::from(json!({ "block": block })));
            }
            Ok(Outcome::from(Value::String(block)))
        }
        MeshCmd::Hooks { print } => run_hooks(*print),
        MeshCmd::Links => crate::mesh::gateway::links(home, json_mode, quiet),
        MeshCmd::Fleet { cmd } => run_fleet(home, cfg, cmd, json_mode),
        MeshCmd::Gateway { cmd } => run_gateway(home, cfg, home_arg, cmd, json_mode, quiet),
        MeshCmd::Work { cmd } => {
            crate::commands::work_cmd::run(home, cfg, cmd, json_mode, quiet)
        }
        MeshCmd::Command { cmd } => run_command(home, cfg, cmd, json_mode),
    }
}

fn run_command(
    home: &A2aHome,
    cfg: &Config,
    cmd: &MeshCommandCmd,
    json_mode: bool,
) -> Result<Outcome, AppError> {
    match cmd {
        MeshCommandCmd::Grant { peer } => {
            let mut grants = CommandGrants::load(home)?;
            grants.grant(peer);
            grants.save(home)?;
            Ok(Outcome::from(Value::Null))
        }
        MeshCommandCmd::Revoke { peer } => {
            let mut grants = CommandGrants::load(home)?;
            grants.revoke(peer);
            grants.save(home)?;
            Ok(Outcome::from(Value::Null))
        }
        MeshCommandCmd::List => {
            let peers = CommandGrants::load(home)?.list();
            if json_mode {
                return Ok(Outcome::from(json!(peers)));
            }
            if peers.is_empty() {
                return Ok(Outcome::from(Value::Null));
            }
            Ok(Outcome::from(Value::String(peers.join("\n"))))
        }
        MeshCommandCmd::Send {
            to,
            instruction,
            instruction_file,
        } => {
            let instruction = directive_instruction(
                instruction.as_deref(),
                instruction_file.as_deref(),
            )?;
            let identity = crate::mesh::keys::ensure_and_verify_gateway_enrollment(
                home,
                &crate::mesh::keys::SystemClock,
            )?;
            let _fleet_id = crate::mesh::keys::fleet_id(home)?;
            let signing_key = crate::mesh::keys::gateway_signing_key(home)?;
            let enroll_token = crate::mesh::keys::gateway_token(home)?;
            let mut directive = Directive::new(
                identity.gateway_id,
                to,
                DirectiveClass::Session,
                instruction,
                enroll_token,
            );
            directive::sign(&mut directive, &signing_key)?;
            // Marker first: an outcome can only be recorded for a directive we
            // know we sent, so a failed marker write must not leave one in flight.
            directive::record_sent(home, &directive)?;
            directive::spool(home, cfg, &directive)?;
            crate::mesh::gateway::append_gateway_row(home, &directive::sent_row(&directive));
            if json_mode {
                return Ok(Outcome::from(json!({
                    "directive_id": directive.directive_id,
                    "from": directive.from,
                    "to": directive.target,
                    "class": directive.class,
                    "ts": directive.ts,
                })));
            }
            Ok(Outcome::from(Value::String(format!(
                "directive {} → {}",
                directive.directive_id, directive.target
            ))))
        }
        MeshCommandCmd::Log => command_log(home),
    }
}

fn directive_instruction(
    instruction: Option<&str>,
    instruction_file: Option<&Path>,
) -> Result<String, AppError> {
    match (instruction, instruction_file) {
        (Some(_), Some(_)) => Err(AppError::new(
            "DIRECTIVE_INSTRUCTION_SOURCE",
            ExitCode::Precondition,
            "provide exactly one of --instruction or --instruction-file",
        )),
        (Some("-"), None) => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text).map_err(|error| {
                AppError::new(
                    "IO",
                    ExitCode::Internal,
                    format!("reading directive instruction from stdin: {error}"),
                )
            })?;
            Ok(text)
        }
        (None, Some(path)) if path == Path::new("-") => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text).map_err(|error| {
                AppError::new(
                    "IO",
                    ExitCode::Internal,
                    format!("reading directive instruction from stdin: {error}"),
                )
            })?;
            Ok(text)
        }
        (Some(text), None) => Ok(text.to_string()),
        (None, Some(path)) => std::fs::read_to_string(path).map_err(|error| {
            AppError::new(
                "IO",
                ExitCode::Precondition,
                format!("reading directive instruction {}: {error}", path.display()),
            )
            .remedy("pass a readable file to --instruction-file, or use --instruction-file - for stdin")
        }),
        (None, None) => Err(AppError::new(
            "DIRECTIVE_INSTRUCTION_SOURCE",
            ExitCode::Precondition,
            "provide exactly one of --instruction or --instruction-file",
        )),
    }
}

fn command_log(home: &A2aHome) -> Result<Outcome, AppError> {
    let path = home.root().join("mesh/command-audit.jsonl");
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Outcome::from(Value::Null));
        }
        Err(error) => {
            return Err(AppError::new(
                "IO",
                ExitCode::Internal,
                format!("reading {}: {error}", path.display()),
            ));
        }
    };
    let text = text.trim_end_matches('\n');
    if text.is_empty() {
        Ok(Outcome::from(Value::Null))
    } else {
        Ok(Outcome::from(Value::String(text.to_string())))
    }
}

pub fn run_hooks(print: bool) -> Result<Outcome, AppError> {
    if !print {
        return Err(AppError::new(
            "MESH_HOOKS_PRINT_REQUIRED",
            ExitCode::Precondition,
            "use --print; a2a never edits Claude Code settings",
        ));
    }
    eprintln!(
        "a2a: merge this into ~/.claude/settings.json yourself — a2a never edits your settings"
    );
    Ok(Outcome::from(Value::String(
        crate::templates::MESH_HOOKS_JSON
            .strip_suffix('\n')
            .unwrap_or(crate::templates::MESH_HOOKS_JSON)
            .to_string(),
    )))
}

fn peer_id(home: &A2aHome, args: &MeshPeerArgs) -> Result<PeerId, AppError> {
    let provider = Provider::from(args.provider);
    presence::resolve_peer_id(home, provider, args.session.as_deref())
}

fn register(home: &A2aHome, id: &PeerId) -> Result<(), AppError> {
    let now = Utc::now();
    let mut p = match presence::load(home, id)? {
        Some(p) => p,
        None => presence::new_presence(home, id, now)?,
    };
    p.last_seen = now;
    p.retired = false;
    save_presence_change(home, &mut p)
}

fn save_presence_change(home: &A2aHome, p: &mut crate::mesh::Presence) -> Result<(), AppError> {
    // Correlate this mesh session with its OS process (console: session id + pid).
    // Only the session's own invocations know their ancestry, so refresh it here.
    if let Some(pid) = crate::mesh::session_pid::find_session_pid(&p.provider) {
        p.extra.insert("pid".to_string(), serde_json::Value::from(pid));
    }
    if let Some(gateway_id) = feed::existing_gateway_id(home) {
        return crate::mesh::gateway::presence_wire::save_local_change(home, p, &gateway_id);
    }
    presence::save(home, p)
}

fn load_or_register(home: &A2aHome, id: &PeerId) -> Result<crate::mesh::Presence, AppError> {
    match presence::load(home, id)? {
        Some(p) => Ok(p),
        None => presence::new_presence(home, id, Utc::now()),
    }
}

fn refuse_status(text: &str) -> Result<(), AppError> {
    let len = text.len();
    if len > STATUS_MAX_BYTES {
        return Err(AppError::new(
            "STATUS_TOO_LARGE",
            ExitCode::Precondition,
            format!("text is {len} bytes, exceeding cap {STATUS_MAX_BYTES} bytes"),
        ));
    }
    scan_or_refuse(text, "SECRET_IN_STATUS")
}

fn post_text(text: Option<&str>, message_file: Option<&Path>) -> Result<String, AppError> {
    match (text, message_file) {
        (Some(_), Some(_)) => Err(AppError::new(
            "POST_MESSAGE_SOURCE",
            ExitCode::Precondition,
            "provide post text, stdin `-`, or --message-file, not more than one",
        )),
        (Some("-"), None) => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text).map_err(|e| {
                AppError::new("IO", ExitCode::Internal, format!("reading stdin: {e}"))
            })?;
            Ok(text)
        }
        (Some(text), None) => Ok(text.to_string()),
        (None, Some(path)) if path == Path::new("-") => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text).map_err(|e| {
                AppError::new("IO", ExitCode::Internal, format!("reading stdin: {e}"))
            })?;
            Ok(text)
        }
        (None, Some(path)) => std::fs::read_to_string(path).map_err(|e| {
            AppError::new(
                "IO",
                ExitCode::Precondition,
                format!("reading {}: {e}", path.display()),
            )
        }),
        (None, None) => Err(AppError::new(
            "POST_MESSAGE_REQUIRED",
            ExitCode::Precondition,
            "provide post text, stdin `-`, or --message-file",
        )),
    }
}

fn note_text(stdin: Option<&str>, message_file: Option<&Path>) -> Result<String, AppError> {
    match (stdin, message_file) {
        (Some(_), Some(_)) => Err(AppError::new(
            "NOTE_MESSAGE_SOURCE",
            ExitCode::Precondition,
            "provide note text on stdin `-` or --message-file, not both",
        )),
        (Some("-"), None) => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text).map_err(|e| {
                AppError::new("IO", ExitCode::Internal, format!("reading stdin: {e}"))
            })?;
            Ok(text)
        }
        (Some(_), None) => Err(AppError::new(
            "NOTE_MESSAGE_SOURCE",
            ExitCode::Precondition,
            "note text must be read from stdin `-` or --message-file",
        )),
        (None, Some(path)) if path == Path::new("-") => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text).map_err(|e| {
                AppError::new("IO", ExitCode::Internal, format!("reading stdin: {e}"))
            })?;
            Ok(text)
        }
        (None, Some(path)) => std::fs::read_to_string(path).map_err(|e| {
            AppError::new(
                "IO",
                ExitCode::Precondition,
                format!("reading {}: {e}", path.display()),
            )
        }),
        (None, None) => Err(AppError::new(
            "NOTE_MESSAGE_REQUIRED",
            ExitCode::Precondition,
            "provide note text on stdin `-` or --message-file",
        )),
    }
}

fn follow_feed(home: &A2aHome, since: u64, json: bool) -> Result<(), AppError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| AppError::new("ASYNC", ExitCode::Internal, format!("starting runtime: {e}")))?;
    runtime.block_on(async move {
        let mut cursor = since;
        loop {
            let entries = feed::read(home, cursor)?;
            if !entries.is_empty() {
                print_feed_entries(&entries, json)?;
                cursor = entries
                    .iter()
                    .map(|entry| entry.seq)
                    .max()
                    .unwrap_or(cursor);
            }
            tokio::select! {
                signal = tokio::signal::ctrl_c() => {
                    signal.map_err(|e| {
                        AppError::new("SIGNAL", ExitCode::Internal, format!("waiting for Ctrl-C: {e}"))
                    })?;
                    return Ok(());
                }
                _ = tokio::time::sleep(FEED_FOLLOW_POLL) => {}
            }
        }
    })
}

fn print_feed_entries(entries: &[FeedEntry], json: bool) -> Result<(), AppError> {
    if json {
        for entry in entries {
            let value = serde_json::to_value(entry).map_err(|e| {
                AppError::new("DATA", ExitCode::Internal, format!("serializing feed: {e}"))
            })?;
            let value = crate::commands::tail::redact_value(&value);
            println!("{}", serde_json::to_string(&value).map_err(|e| {
                AppError::new("DATA", ExitCode::Internal, format!("serializing feed: {e}"))
            })?);
        }
    } else {
        let text = human_feed(entries);
        if !text.is_empty() {
            println!("{text}");
        }
    }
    std::io::stdout()
        .flush()
        .map_err(|e| AppError::new("IO", ExitCode::Internal, format!("flushing stdout: {e}")))
}

fn refs(beads: &[String], workers: &[String]) -> Value {
    let mut obj = serde_json::Map::new();
    if !beads.is_empty() {
        obj.insert("beads".to_string(), json!(beads));
    }
    if !workers.is_empty() {
        obj.insert("worker".to_string(), json!(workers));
    }
    Value::Object(obj)
}

fn human_feed(entries: &[FeedEntry]) -> String {
    entries
        .iter()
        .map(|entry| {
            crate::redact::redact_egress(&format!(
                "{} {} {} — {}",
                feed::origin_citation(entry),
                entry.ts.to_rfc3339_opts(SecondsFormat::Secs, true),
                short_peer(&entry.from),
                entry.text.lines().next().unwrap_or("")
            ))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn human_notes(notes: &[Note]) -> String {
    notes
        .iter()
        .map(|note| {
            crate::redact::redact_egress(&format!(
                "{} {} -> {} — {}",
                note.ts.to_rfc3339_opts(SecondsFormat::Secs, true),
                short_peer(&note.from),
                short_peer(&note.to),
                note.text.lines().next().unwrap_or("")
            ))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn human_roster(rows: &[RosterRow]) -> String {
    rows.iter()
        .map(|row| {
            crate::redact::redact_egress(&format!(
                "{} {}{} notes={}{}{}",
                row.peer,
                label(row.label),
                row.home_gateway
                    .as_deref()
                    .map(|gateway| format!(" via {gateway}"))
                    .unwrap_or_default(),
                row.unread_notes,
                row.worker_id
                    .as_deref()
                    .map(|id| format!(" worker={id}"))
                    .unwrap_or_default(),
                row.working_on
                    .as_deref()
                    .map(|w| format!(" — {w}"))
                    .unwrap_or_default()
            ))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn label(label: presence::Label) -> &'static str {
    match label {
        presence::Label::Active => "active",
        presence::Label::Stale => "stale",
        presence::Label::Retired => "retired",
    }
}

fn short_peer(peer: &str) -> String {
    let Some((provider, uuid)) = peer.split_once(':') else {
        return peer.chars().take(12).collect();
    };
    format!("{}:{}", provider, uuid.chars().take(8).collect::<String>())
}

fn run_fleet(
    home: &A2aHome,
    cfg: &Config,
    cmd: &MeshFleetCmd,
    json_mode: bool,
) -> Result<Outcome, AppError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| {
            AppError::new(
                "RUNTIME",
                ExitCode::Internal,
                format!("starting registry runtime: {e}"),
            )
        })?;
    match cmd {
        MeshFleetCmd::Init { registry } => {
            let fleet_dir = home.root().join("mesh").join("fleet");
            let new_fleet = !fleet_dir.join("root.key").exists()
                && !fleet_dir.join("root.pub").exists();
            let fleet = crate::mesh::keys::fleet_init(home)?;
            if new_fleet {
                crate::commands::config_roots::set_mesh_gateway_bool(
                    home,
                    "require_signed_rows",
                    true,
                )?;
            }
            let root_fingerprint = crate::mesh::keys::fleet_root_fingerprint(home)?;
            if let Some(registry) = registry {
                let url = registry_input(registry)?;
                write_registry_env(home, &url)?;
                rt.block_on(async {
                    let registry = open_fleet_registry(home, &url, Utc::now())?;
                    apply_mesh_migrations(&registry).await.map(|_| ())
                })?;
            }
            Ok(Outcome::from(json!({
                "fleet_id": fleet.fleet_id,
                "root_fingerprint": root_fingerprint
            })))
        }
        MeshFleetCmd::Ls { json } => {
            let url = read_registry_env(home)?;
            let now = Utc::now();
            let marks = RowMarkStore::open(home)?;
            let verify_cfg = RowVerifyCfg::from_config(now, cfg);
            let rows = rt.block_on(async {
                let registry = open_registry(
                    &url,
                    reader_roots(home)?,
                    crate::mesh::keys::fleet_id(home)?,
                )?
                .with_reader_state(marks.clone(), verify_cfg.clone());
                registry.discover().await
            })?;
            let conflicts = endpoint_conflicts(&rows);
            if json_mode || *json {
                let data = rows
                    .iter()
                    .map(|row| fleet_row_json(home, row, now, &marks, &verify_cfg, &conflicts))
                    .collect::<Vec<_>>();
                return Ok(Outcome::from(json!({ "rows": data })));
            }
            Ok(Outcome::from(Value::String(human_fleet_rows(
                home,
                &rows,
                now,
                &marks,
                &verify_cfg,
                &conflicts,
            ))))
        }
        MeshFleetCmd::ForgetSigned { gateway_id } => {
            let mut marks = RowMarkStore::open(home)?;
            marks.try_forget_signed(gateway_id)?;
            eprintln!(
                "a2a: DELIBERATE LOCAL STATE CHANGE: CLEARED replay high-water and row digest for {gateway_id}; KEPT first-signature bit"
            );
            Ok(Outcome::from(json!({
                "gateway_id": gateway_id,
                "cleared": ["high_water", "msg_digest"],
                "kept": ["first_signature", "pinned_pubkey_b64", "highest_key_epoch"]
            })))
        }
        MeshFleetCmd::ClearSignature { gateway_id } => {
            let mut marks = RowMarkStore::open(home)?;
            marks.try_clear_signature(gateway_id)?;
            eprintln!(
                "a2a: DELIBERATE LOCAL TRUST DOWNGRADE: CLEARED first-signature bit for {gateway_id}; KEPT replay high-water, digest, pinned key, and key epoch"
            );
            Ok(Outcome::from(json!({
                "gateway_id": gateway_id,
                "cleared": ["first_signature"],
                "kept": ["high_water", "msg_digest", "pinned_pubkey_b64", "highest_key_epoch"]
            })))
        }
        MeshFleetCmd::Migrate => {
            require_fleet_root_key(home)?;
            let url = read_registry_env(home)?;
            let applied = rt.block_on(async {
                let registry = open_fleet_registry(home, &url, Utc::now())?;
                apply_mesh_migrations(&registry).await
            })?;
            Ok(Outcome::from(json!({ "applied": applied })))
        }
        MeshFleetCmd::Revoke { gateway_id } => {
            require_fleet_root_key(home)?;
            let url = read_registry_env(home)?;
            let fleet_id = crate::mesh::keys::fleet_id(home)?;
            let roots = reader_roots(home)?;
            let ledger = EnrollLedger::load(home)?;
            let (registry, live_row) = rt.block_on(async {
                let registry = open_fleet_registry(home, &url, Utc::now())?;
                let live_row = registry
                    .discover()
                    .await?
                    .into_iter()
                    .find(|(row, _verdict)| row.gateway_id == *gateway_id)
                    .map(|(row, _verdict)| row);
                Ok::<_, AppError>((registry, live_row))
            })?;
            let key_epoch = enrollment_epoch(
                gateway_id,
                false,
                &ledger,
                live_row.as_ref(),
                &roots,
            )?;
            let record = crate::mesh::keys::mint_revocation(
                home,
                gateway_id,
                key_epoch,
                &crate::mesh::keys::SystemClock,
            )?;
            let claims = crate::mesh::keys::verify_revocation(&record, &roots)?;
            let revoked_at = DateTime::from_timestamp(claims.revoked_at, 0).ok_or_else(|| {
                AppError::new(
                    "REVOCATION_INVALID",
                    ExitCode::Internal,
                    "minted revocation timestamp is out of range",
                )
            })?;
            rt.block_on(registry.revoke(&fleet_id, gateway_id, &record, revoked_at))?;
            Ok(Outcome::from(json!({
                "fleet_id": fleet_id,
                "gateway_id": gateway_id,
                "key_epoch": key_epoch,
                "revoked_at": revoked_at,
                "revocation": record,
            })))
        }
        MeshFleetCmd::Enroll {
            gateway_id,
            pubkey,
            out,
            rebind,
            sign_with,
        } => {
            require_fleet_root_key(home)?;
            let roots = reader_roots(home)?;
            let mut ledger = EnrollLedger::load(home)?;
            let (registry, live_row) = if registry_env_path(home).exists() {
                let url = read_registry_env(home)?;
                let (registry, live_row) = rt.block_on(async {
                    let registry = open_fleet_registry(home, &url, Utc::now())?;
                    let live_row = registry
                        .discover()
                        .await?
                        .into_iter()
                        .find(|(row, _verdict)| row.gateway_id == *gateway_id)
                        .map(|(row, _verdict)| row);
                    Ok::<_, AppError>((registry, live_row))
                })?;
                (Some(registry), live_row)
            } else {
                (None, None)
            };
            if !rebind {
                enroll_conflict(gateway_id, pubkey, &ledger, live_row.as_ref())?;
            }
            let key_epoch = enrollment_epoch(
                gateway_id,
                *rebind,
                &ledger,
                live_row.as_ref(),
                &roots,
            )?;
            let (token, claims, issuing_root_fpr) =
                crate::mesh::keys::enroll_gateway_token_at_epoch_with(
                    home,
                    gateway_id,
                    pubkey,
                    key_epoch,
                    *sign_with,
                    &crate::mesh::keys::SystemClock,
                )?;
            if *rebind {
                if let Some(registry) = &registry {
                    rt.block_on(registry.clear_legacy_revoked_at(
                        &claims.fleet_id,
                        gateway_id,
                    ))?;
                }
            }
            ledger.record(
                home,
                LedgerEntry::from_claims(&claims, issuing_root_fpr.clone()),
            )?;
            let reminder =
                "joining machine needs: token + mesh/fleet/root.pub + mesh/fleet/registry.env";
            if out == "-" {
                if json_mode {
                    return Ok(Outcome::from(json!({
                        "token": token,
                        "key_epoch": key_epoch,
                        "issuing_root_fpr": issuing_root_fpr,
                        "reminder": reminder
                    })));
                }
                eprintln!("a2a: {reminder}");
                return Ok(Outcome::from(Value::String(token)));
            }
            write_file_0600(Path::new(out), &(token.clone() + "\n"))?;
            Ok(Outcome::from(json!({
                "token_path": out,
                "key_epoch": key_epoch,
                "issuing_root_fpr": issuing_root_fpr,
                "reminder": reminder
            })))
        }
        MeshFleetCmd::RotateRoot {
            stage,
            abort,
            promote,
            retire,
            force,
            out,
        } => {
            if *stage {
                let staged = crate::mesh::keys::stage_root(
                    home,
                    &crate::mesh::keys::SystemClock,
                    *force,
                )?;
                if let Some(path) = out.as_deref().filter(|path| *path != "-") {
                    write_file_0600(Path::new(path), &(staged.announcement.clone() + "\n"))?;
                    return Ok(Outcome::from(json!({
                        "fleet_id": staged.fleet_id,
                        "current_fingerprint": staged.current_fingerprint,
                        "next_fingerprint": staged.next_fingerprint,
                        "announcement_path": path,
                    })));
                }
                if !json_mode {
                    return Ok(Outcome::from(Value::String(format!(
                        "staged next root {}\n{}",
                        staged.next_fingerprint, staged.announcement
                    ))));
                }
                return Ok(Outcome::from(json!({
                    "fleet_id": staged.fleet_id,
                    "current_fingerprint": staged.current_fingerprint,
                    "next_fingerprint": staged.next_fingerprint,
                    "announcement": staged.announcement,
                })));
            }
            if *abort {
                let ledger = EnrollLedger::load(home)?;
                let next_fingerprint =
                    crate::mesh::keys::abort_root_stage(home, *force, &ledger)?;
                return Ok(Outcome::from(json!({
                    "aborted": true,
                    "next_fingerprint": next_fingerprint,
                })));
            }
            if *promote {
                let now = Utc::now();
                let evidence = gather_rotation_evidence(home, cfg, &rt, now)?;
                let phase = rotation::phase(&evidence);
                if phase != RotationPhase::Phase2 {
                    return Err(rotation_phase_unmet(&evidence, phase));
                }
                let promoted_from_fpr = evidence.current_fpr.clone();
                let promoted_to_fpr = evidence
                    .next_fpr
                    .clone()
                    .expect("phase 2 before promote has a next root");
                crate::mesh::keys::promote_root(
                    home,
                    &crate::mesh::keys::SystemClock,
                )?;
                if !json_mode {
                    return Ok(Outcome::from(Value::String(format!(
                        "promoted root {promoted_to_fpr}; previous root {promoted_from_fpr} remains held for soak"
                    ))));
                }
                return Ok(Outcome::from(json!({
                    "promoted": true,
                    "promoted_from_fpr": promoted_from_fpr,
                    "promoted_to_fpr": promoted_to_fpr,
                    "phase": phase,
                })));
            }
            if *retire {
                let now = Utc::now();
                let evidence = gather_rotation_evidence(home, cfg, &rt, now)?;
                let phase = rotation::phase(&evidence);
                if phase != RotationPhase::Phase2 {
                    return Err(rotation_phase_unmet(&evidence, phase));
                }
                let soak = rotation::soak_state(
                    &evidence,
                    now.timestamp(),
                    cfg.mesh.gateway.rotation_soak_secs,
                );
                if !*force && soak != SoakState::Satisfied {
                    return Err(rotation_soak_unmet(&soak));
                }
                let retired_fpr = crate::mesh::keys::retire_root(home)?;
                if !json_mode {
                    let force_note = if *force {
                        "; soak skipped by --force"
                    } else {
                        ""
                    };
                    return Ok(Outcome::from(Value::String(format!(
                        "retired previous root {retired_fpr}{force_note}"
                    ))));
                }
                return Ok(Outcome::from(json!({
                    "retired": true,
                    "retired_fpr": retired_fpr,
                    "phase": phase,
                    "soak": soak,
                    "soak_skipped": *force,
                    "message": if *force { Some("soak skipped by --force") } else { None },
                })));
            }
            unreachable!("clap requires one root rotation operation")
        }
        MeshFleetCmd::RotationStatus { json } => {
            let ledger_path = home.root().join("mesh/fleet/enrollments.json");
            if !ledger_path.is_file() || !registry_env_path(home).is_file() {
                return Err(rotation_status_unavailable(home));
            }
            let roots = crate::mesh::keys::RootSet::load(home)?;
            let fleet_id = crate::mesh::keys::fleet_id(home)?;
            let ledger = EnrollLedger::load(home)?;
            let state = RotationState::load(home)?;
            let url = read_registry_env(home)?;
            let now = Utc::now();
            let rows = rt.block_on(async {
                open_registry(&url, roots.clone(), fleet_id.clone())?
                    .with_reader_state(
                        RowMarkStore::open(home)?,
                        RowVerifyCfg::from_config(now, cfg),
                    )
                    .discover()
                    .await
            })?;
            let evidence = rotation::gather_evidence(
                home,
                &roots,
                &rows,
                &ledger,
                &state,
                now.timestamp(),
            )?;
            let status = RotationStatus::from_evidence(
                fleet_id,
                &roots,
                &rows,
                evidence,
                now.timestamp(),
                cfg.mesh.gateway.rotation_soak_secs,
            );
            if json_mode || *json {
                return Ok(Outcome::from(serde_json::to_value(&status).map_err(
                    |error| AppError::new("SERIALIZE", ExitCode::Internal, error.to_string()),
                )?));
            }
            Ok(Outcome::from(Value::String(status.render_human())))
        }
        MeshFleetCmd::SetRegistry { url, allow_empty } => {
            let url = registry_input(url)?;
            let roots = reader_roots(home)?;
            let fleet_id = crate::mesh::keys::fleet_id(home)?;
            let now = Utc::now();
            let marks = RowMarkStore::open(home)?;
            let verify_cfg = RowVerifyCfg::from_config(now, cfg);
            let allow_empty = *allow_empty;
            let rows = rt.block_on(async {
                let registry = open_registry(&url, roots, fleet_id.clone())?
                    .with_reader_state(marks.clone(), verify_cfg.clone());
                let fleet_ids = registry.fleet_ids().await?;
                if let Some(other) = fleet_ids.iter().find(|seen| *seen != &fleet_id) {
                    return Err(registry_set_refused(&fleet_id, other));
                }
                // The wrong-fleet check above only fires on a conflicting fleet;
                // an empty registry slips through and would silently re-home this
                // machine onto a fat-fingered, fleet-less DB. Refuse unless the
                // operator explicitly adopts a fresh registry (a2a-9mn).
                if !allow_empty && !fleet_ids.contains(&fleet_id) {
                    return Err(registry_set_empty(&fleet_id));
                }
                let rows = registry.discover().await?;
                if let Some((row, _verdict)) =
                    rows.iter().find(|(row, _verdict)| row.fleet_id != fleet_id)
                {
                    return Err(registry_set_refused(&fleet_id, &row.fleet_id));
                }
                Ok(rows)
            })?;
            write_registry_env(home, &url)?;
            let conflicts = endpoint_conflicts(&rows);
            if json_mode {
                let data = rows
                    .iter()
                    .map(|row| fleet_row_json(home, row, now, &marks, &verify_cfg, &conflicts))
                    .collect::<Vec<_>>();
                return Ok(Outcome::from(json!({
                    "fleet_id": fleet_id,
                    "rows": data,
                })));
            }
            let rendered = human_fleet_rows(home, &rows, now, &marks, &verify_cfg, &conflicts);
            let summary = format!("fleet={fleet_id} rows={}", rows.len());
            Ok(Outcome::from(Value::String(if rendered.is_empty() {
                summary
            } else {
                format!("{rendered}\n{summary}")
            })))
        }
        MeshFleetCmd::Renew {
            gateway_id,
            json,
            out,
        } => {
            require_fleet_root_key(home)?;
            let url = read_registry_env(home)?;
            let rows = rt.block_on(async {
                let registry = open_fleet_registry(home, &url, Utc::now())?;
                registry.discover().await
            })?;
            let Some((row, verdict)) = rows
                .into_iter()
                .find(|(row, _verdict)| row.gateway_id == *gateway_id)
            else {
                return Err(renewal_not_eligible(gateway_id, "unknown_gateway"));
            };
            let self_gateway = crate::mesh::keys::gateway_identity(home, false)?.gateway_id;
            let mut token = String::new();
            let renewed = crate::mesh::renewal::renew_member(
                home,
                cfg,
                &self_gateway,
                &row,
                verdict,
                &crate::mesh::keys::SystemClock,
                true,
                Some(&mut token),
            )?;
            let exp = match renewed {
                crate::mesh::renewal::MemberRenewal::Sent { exp } => exp,
                crate::mesh::renewal::MemberRenewal::Skipped(reason) => {
                    return Err(renewal_not_eligible(gateway_id, reason));
                }
            };
            if let Some(out) = out {
                write_file_0600(Path::new(out), &(token + "\n"))?;
            }
            let expires_at = exp_rfc3339(exp);
            if json_mode || *json {
                return Ok(Outcome::from(json!({
                    "sent": true,
                    "gateway_id": gateway_id,
                    "exp": exp,
                    "expires_at": expires_at,
                    "token_path": out,
                })));
            }
            let out_suffix = out
                .as_deref()
                .map(|out| format!("; wrote {out}"))
                .unwrap_or_default();
            Ok(Outcome::from(Value::String(format!(
                "sent token renewal to {gateway_id}; expires {expires_at}{out_suffix}"
            ))))
        }
        MeshFleetCmd::HardeningStatus { json } => {
            let url = read_registry_env(home)?;
            let now = Utc::now();
            let rows = rt.block_on(async {
                open_registry(
                    &url,
                    reader_roots(home)?,
                    crate::mesh::keys::fleet_id(home)?,
                )?
                .with_reader_state(
                    RowMarkStore::open(home)?,
                    RowVerifyCfg::from_config(now, cfg),
                )
                .discover()
                .await
            })?;
            let status = hardening_status(&rows);
            if json_mode || *json {
                return Ok(Outcome::from(
                    serde_json::to_value(status).map_err(|error| {
                        AppError::new("SERIALIZE", ExitCode::Internal, error.to_string())
                    })?,
                ));
            }
            Ok(Outcome::from(Value::String(format!(
                "require_signed_rows enforcing={} not_enforcing={} unknown={}\nauto_push enforcing={} not_enforcing={} unknown={}",
                status.require_signed_rows.enforcing,
                status.require_signed_rows.not_enforcing,
                status.require_signed_rows.unknown,
                status.auto_push.enforcing,
                status.auto_push.not_enforcing,
                status.auto_push.unknown,
            ))))
        }
    }
}

fn gather_rotation_evidence(
    home: &A2aHome,
    cfg: &Config,
    runtime: &tokio::runtime::Runtime,
    now: DateTime<Utc>,
) -> Result<RotationEvidence, AppError> {
    let roots = crate::mesh::keys::RootSet::load(home)?;
    let ledger = EnrollLedger::load(home)?;
    let state = RotationState::load(home)?;
    let rows = if registry_env_path(home).exists() {
        let url = read_registry_env(home)?;
        runtime.block_on(async {
            open_registry(
                &url,
                roots.clone(),
                crate::mesh::keys::fleet_id(home)?,
            )?
            .with_reader_state(
                RowMarkStore::open(home)?,
                RowVerifyCfg::from_config(now, cfg),
            )
            .discover()
            .await
        })?
    } else {
        Vec::new()
    };
    rotation::gather_evidence(
        home,
        &roots,
        &rows,
        &ledger,
        &state,
        now.timestamp(),
    )
}

fn rotation_status_unavailable(home: &A2aHome) -> AppError {
    AppError::new(
        "ROTATION_STATUS_UNAVAILABLE",
        ExitCode::Precondition,
        format!(
            "rotation status needs both {} and {}",
            home.root().join("mesh/fleet/enrollments.json").display(),
            registry_env_path(home).display(),
        ),
    )
    .remedy(
        "run fleet enrollment from this owner home and install a registry credential before retrying rotation-status",
    )
}

fn registry_set_refused(local_fleet_id: &str, observed_fleet_id: &str) -> AppError {
    let observed_display = crate::mesh::render::escape_untrusted(observed_fleet_id, 128).text;
    AppError::new(
        "REGISTRY_SET_REFUSED",
        ExitCode::Precondition,
        format!(
            "the new registry exposes fleet {observed_display}, but this machine holds roots for fleet {local_fleet_id}"
        ),
    )
    .remedy(
        "use a credential scoped to this machine's existing fleet; set-registry never re-homes a machine",
    )
    .data(json!({
        "local_fleet_id": local_fleet_id,
        "observed_fleet_id": observed_fleet_id,
    }))
}

fn registry_set_empty(local_fleet_id: &str) -> AppError {
    AppError::new(
        "REGISTRY_SET_EMPTY",
        ExitCode::Precondition,
        format!(
            "the new registry holds no fleet at all, so it does not contain fleet {local_fleet_id}"
        ),
    )
    .remedy(
        "point set-registry at a registry that already holds this fleet; to intentionally adopt a fresh/migrated registry pass --allow-empty (or use `fleet init --registry` for a brand-new fleet)",
    )
    .data(json!({ "local_fleet_id": local_fleet_id }))
}

fn rotation_phase_unmet(evidence: &RotationEvidence, phase: RotationPhase) -> AppError {
    let target = evidence
        .next_fpr
        .as_deref()
        .unwrap_or(&evidence.current_fpr);
    let mut blockers = evidence.unaccounted.clone();
    blockers.extend(
        evidence
            .members
            .iter()
            .filter(|member| member.verified_issuer_fpr.as_deref() != Some(target))
            .map(|member| member.gateway_id.clone()),
    );
    blockers.sort();
    blockers.dedup();
    let detail = if blockers.is_empty() {
        "no complete ledgered member evidence is available".to_string()
    } else {
        format!("members not proven on the target root: {}", blockers.join(", "))
    };
    AppError::new(
        "ROTATION_PHASE_UNMET",
        ExitCode::Precondition,
        format!("root rotation is {phase:?}; {detail}"),
    )
    .remedy(
        "re-enroll members with `a2a mesh fleet enroll --sign-with next`, install the announcement, restart and re-sign their rows, then retry",
    )
    .data(json!({"phase": phase, "members": blockers}))
}

fn rotation_soak_unmet(soak: &SoakState) -> AppError {
    let detail = match soak {
        SoakState::NotPromoted => "the staged root has not been promoted".to_string(),
        SoakState::Pending {
            missing,
            seconds_remaining,
        } => format!(
            "handshake evidence missing for [{}]; {seconds_remaining} soak seconds remain",
            missing.join(", ")
        ),
        SoakState::Satisfied => "the soak predicate is satisfied".to_string(),
    };
    AppError::new(
        "ROTATION_SOAK_UNMET",
        ExitCode::Precondition,
        detail,
    )
    .remedy(
        "wait for every member to handshake under the promoted root and for the configured soak interval, or use --force to skip only the soak",
    )
    .data(json!({"soak": soak}))
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
struct EnforcementCounts {
    enforcing: usize,
    not_enforcing: usize,
    unknown: usize,
}

impl EnforcementCounts {
    fn observe(&mut self, value: Option<bool>) {
        match value {
            Some(true) => self.enforcing += 1,
            Some(false) => self.not_enforcing += 1,
            None => self.unknown += 1,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct HardeningRow {
    gateway_id: String,
    verdict: String,
    enforce_require_signed_rows: Option<bool>,
    enforce_auto_push: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
struct HardeningStatus {
    require_signed_rows: EnforcementCounts,
    auto_push: EnforcementCounts,
    rows: Vec<HardeningRow>,
}

fn hardening_status(rows: &[(GatewayRow, RowVerdict)]) -> HardeningStatus {
    let mut require_signed_rows = EnforcementCounts::default();
    let mut auto_push = EnforcementCounts::default();
    let mut status_rows = Vec::with_capacity(rows.len());
    for (row, verdict) in rows {
        let verified_msg = if matches!(verdict, RowVerdict::ValidSigned) {
            row.row_msg
                .as_deref()
                .and_then(|row_msg| crate::mesh::row_sig::parse_row_msg_strict(row_msg).ok())
        } else {
            None
        };
        let enforce_require_signed_rows = verified_msg
            .as_ref()
            .map(|row_msg| row_msg.enforce_require_signed_rows);
        let enforce_auto_push = verified_msg
            .as_ref()
            .map(|row_msg| row_msg.enforce_auto_push);
        require_signed_rows.observe(enforce_require_signed_rows);
        auto_push.observe(enforce_auto_push);
        status_rows.push(HardeningRow {
            gateway_id: row.gateway_id.clone(),
            verdict: verdict.label().to_string(),
            enforce_require_signed_rows,
            enforce_auto_push,
        });
    }
    HardeningStatus {
        require_signed_rows,
        auto_push,
        rows: status_rows,
    }
}

fn open_fleet_registry(
    home: &A2aHome,
    url: &str,
    now: DateTime<Utc>,
) -> Result<RegistryHandle, AppError> {
    let roots = reader_roots(home)?;
    let fleet_id = crate::mesh::keys::fleet_id(home)?;
    let marks = RowMarkStore::open(home)?;
    Ok(open_registry(url, roots, fleet_id)?
        .with_reader_state(marks, RowVerifyCfg::new(now)))
}

fn run_gateway(
    home: &A2aHome,
    cfg: &Config,
    home_arg: Option<&Path>,
    cmd: &MeshGatewayCmd,
    json_mode: bool,
    quiet: bool,
) -> Result<Outcome, AppError> {
    match cmd {
        MeshGatewayCmd::Run {
            daemon,
            daemonized,
        } => crate::mesh::gateway::run(home, cfg, quiet, *daemon, *daemonized),
        MeshGatewayCmd::Status => crate::mesh::gateway::status(home, json_mode),
        MeshGatewayCmd::Stop => crate::mesh::gateway::stop(home),
        MeshGatewayCmd::InstallService => {
            crate::mesh::gateway::install_service(home, cfg, home_arg, quiet)
        }
        MeshGatewayCmd::UninstallService => crate::mesh::gateway::uninstall_service(home, quiet),
        MeshGatewayCmd::Identity => {
            let identity = crate::mesh::keys::gateway_identity(home, false)?;
            let pubkey_b64 = crate::mesh::keys::gateway_public_key_b64(home)?;
            let pubkey_fpr = crate::mesh::keys::gateway_public_key_fingerprint(home)?;
            if !json_mode {
                return Ok(Outcome::from(Value::String(format!(
                    "gateway_id={} pubkey_b64={} pubkey_fpr={} cert_fpr={}",
                    identity.gateway_id, pubkey_b64, pubkey_fpr, identity.cert_fpr
                ))));
            }
            Ok(Outcome::from(json!({
                "gateway_id": identity.gateway_id,
                "pubkey_b64": pubkey_b64,
                "pubkey_fpr": pubkey_fpr,
                "cert_fpr": identity.cert_fpr,
            })))
        }
        MeshGatewayCmd::InstallToken { file } => {
            let token = token_input(file)?;
            let installed = crate::mesh::keys::install_gateway_token_guarded(
                home,
                token.trim(),
                &crate::mesh::keys::SystemClock,
                crate::mesh::keys::InstallGuard::Manual,
            )?;
            for guard in &installed.bypassed {
                eprintln!("a2a: warning: bypassed guard: {guard} (manual install)");
            }
            let claims = installed.claims;
            let resigned = if home.root().join("mesh/fleet/registry.env").exists() {
                Some(resign_gateway_row(home, cfg)?)
            } else {
                None
            };
            if !json_mode {
                let resign_suffix = resigned
                    .as_ref()
                    .map(|row| format!("; re-signed registry row at {}", row.signed_at))
                    .unwrap_or_default();
                return Ok(Outcome::from(Value::String(format!(
                    "installed gateway token for {}{}",
                    claims.gateway_id, resign_suffix
                ))));
            }
            Ok(Outcome::from(json!({
                "installed": true,
                "fleet_id": claims.fleet_id,
                "gateway_id": claims.gateway_id,
                "exp": claims.exp,
                "bypassed": installed.bypassed,
                "signed_at": resigned.as_ref().map(|row| row.signed_at),
                "row_msg_sha256": resigned.as_ref().map(|row| row.row_msg_sha256.as_str()),
            })))
        }
        MeshGatewayCmd::InstallRootNext { file } => {
            let announcement = token_input(file)?;
            let installed = crate::mesh::keys::install_root_next(
                home,
                announcement.trim(),
                &crate::mesh::keys::SystemClock,
            )?;
            let reminder = "restart the gateway to load the staged root";
            if !json_mode {
                return Ok(Outcome::from(Value::String(format!(
                    "installed next root {} for {}; token reverified={}; {reminder}",
                    installed.next_fpr, installed.fleet_id, installed.token_reverified
                ))));
            }
            Ok(Outcome::from(json!({
                "fleet_id": installed.fleet_id,
                "next_fpr": installed.next_fpr,
                "token_reverified": installed.token_reverified,
                "restart_required": true,
                "reminder": reminder,
            })))
        }
        MeshGatewayCmd::Renew { json } => {
            let renewal = renew_self_now(home, cfg, &crate::mesh::keys::SystemClock)?;
            let claims = &renewal.claims;
            let resigned = if renewal.renewed && registry_env_path(home).exists() {
                match resign_gateway_row(home, cfg) {
                    Ok(resigned) => Some(resigned),
                    Err(err) => {
                        eprintln!(
                            "a2a: warning: token installed, but the registry row was not re-signed: {}: {} (the gateway re-signs it on its next tick; or run `a2a mesh gateway resign`)",
                            err.code, err.message
                        );
                        None
                    }
                }
            } else {
                None
            };
            let expires_at = exp_rfc3339(claims.exp);
            let message = (!renewal.renewed).then(|| {
                format!(
                    "gateway token for {} was minted this second and is already the newest; not renewed",
                    claims.gateway_id
                )
            });
            if json_mode || *json {
                let mut data = json!({
                    "renewed": renewal.renewed,
                    "gateway_id": claims.gateway_id,
                    "exp": claims.exp,
                    "expires_at": expires_at,
                    "signed_at": resigned.as_ref().map(|row| row.signed_at),
                });
                if let Some(message) = &message {
                    data["message"] = json!(message);
                }
                return Ok(Outcome::from(data));
            }
            if let Some(message) = message {
                return Ok(Outcome::from(Value::String(format!(
                    "{message}; expires {expires_at}"
                ))));
            }
            Ok(Outcome::from(Value::String(format!(
                "renewed gateway token for {}; expires {expires_at}",
                claims.gateway_id
            ))))
        }
        MeshGatewayCmd::Resign => {
            let resigned = resign_gateway_row(home, cfg)?;
            Ok(Outcome::from(json!({
                "gateway_id": resigned.gateway_id,
                "signed_at": resigned.signed_at,
                "row_msg_sha256": resigned.row_msg_sha256,
            })))
        }
    }
}

/// What `a2a mesh gateway renew` did on a root home.
#[derive(Debug)]
pub struct SelfRenewNow {
    /// The token now on disk.
    pub claims: crate::mesh::keys::TokenClaims,
    /// False only when the current token was minted in this same second: a
    /// fresh mint would carry the same `exp`, and the guarded install refuses
    /// anything not strictly newer. The current token is then already the
    /// newest one this clock can produce.
    pub renewed: bool,
}

/// `a2a mesh gateway renew`: on a root home, mint and install a fresh token for
/// this gateway now, regardless of the renewal window (and of
/// `token_renew_days = 0`). A member home is refused with `GATEWAY_NOT_ROOT`.
pub fn renew_self_now(
    home: &A2aHome,
    cfg: &Config,
    clock: &dyn crate::mesh::keys::Clock,
) -> Result<SelfRenewNow, AppError> {
    if !crate::mesh::renewal::is_root_home(home) {
        return Err(gateway_not_root(home));
    }
    match crate::mesh::renewal::self_renew(home, cfg, clock, true) {
        Ok(Some(claims)) => Ok(SelfRenewNow {
            claims,
            renewed: true,
        }),
        Ok(None) => Err(AppError::new(
            "INTERNAL",
            ExitCode::Internal,
            "forced self-renew on a root home renewed nothing",
        )),
        Err(err) if err.code == "TOKEN_NOT_NEWER" => {
            let identity = crate::mesh::keys::gateway_identity(home, false)?;
            let pubkey_b64 = crate::mesh::keys::gateway_public_key_b64(home)?;
            match crate::mesh::keys::verify_gateway_token(
                home,
                &identity.gateway_id,
                &pubkey_b64,
                clock,
            ) {
                Ok(current) if current.issued_at >= clock.now().timestamp() => Ok(SelfRenewNow {
                    claims: current,
                    renewed: false,
                }),
                _ => Err(err),
            }
        }
        Err(err) => Err(err),
    }
}

fn gateway_not_root(home: &A2aHome) -> AppError {
    let gateway_id = home
        .root()
        .join("mesh")
        .join("gateway")
        .join("gw.key")
        .exists()
        .then(|| crate::mesh::keys::gateway_identity(home, false).ok())
        .flatten()
        .map(|identity| identity.gateway_id)
        .unwrap_or_else(|| "<your-gateway-id>".to_string());
    AppError::new(
        "GATEWAY_NOT_ROOT",
        ExitCode::Usage,
        "only the fleet root (the home holding mesh/fleet/root.key) can mint gateway tokens; this home is a member",
    )
    .remedy(format!(
        "the fleet root renews members automatically inside the window; for an immediate renewal ask the root to run `a2a mesh fleet renew {gateway_id}`"
    ))
}

fn renewal_not_eligible(gateway_id: &str, reason: &str) -> AppError {
    let why = match reason {
        "unknown_gateway" => "the registry has no row for this gateway id",
        "self" => "this is the fleet root's own gateway",
        "revoked" => "the gateway is revoked",
        "not_valid_signed" => "its registry row is not validly signed (a legacy or tampered row)",
        "stale" => "its registry row has no recent heartbeat",
        "token_unverifiable" => "its registry row token does not verify against a held fleet root",
        _ => "it is not due",
    };
    let err = AppError::new(
        "RENEWAL_NOT_ELIGIBLE",
        ExitCode::Precondition,
        format!("gateway {gateway_id} is not eligible for renewal: {reason} ({why})"),
    );
    match reason {
        "self" => err.remedy("renew the root's own token with `a2a mesh gateway renew`"),
        "unknown_gateway" => err.remedy("check the id with `a2a mesh fleet ls`"),
        "not_valid_signed" | "stale" | "token_unverifiable" => err.remedy(format!(
            "renew by hand: get the member's pubkey from `a2a mesh gateway identity` on that machine, run `a2a mesh fleet enroll --gateway-id {gateway_id} --pubkey <b64> --out <file>`, copy the file there and run `a2a mesh gateway install-token --file <file>`"
        )),
        _ => err,
    }
}

fn exp_rfc3339(exp: i64) -> String {
    DateTime::from_timestamp(exp, 0)
        .map(|at| at.to_rfc3339_opts(SecondsFormat::Secs, true))
        .unwrap_or_else(|| exp.to_string())
}

struct GatewayResignResult {
    gateway_id: String,
    signed_at: DateTime<Utc>,
    row_msg_sha256: String,
}

fn resign_gateway_row(
    home: &A2aHome,
    cfg: &Config,
) -> Result<GatewayResignResult, AppError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| {
            AppError::new(
                "RUNTIME",
                ExitCode::Internal,
                format!("starting registry runtime: {err}"),
            )
        })?;
    runtime.block_on(async {
        let registry_url = read_registry_env(home)?;
        let registry = open_registry(
            &registry_url,
            reader_roots(home)?,
            crate::mesh::keys::fleet_id(home)?,
        )?
        .with_reader_state(
            RowMarkStore::open(home)?,
            RowVerifyCfg::from_config(Utc::now(), cfg),
        );
        let row = crate::mesh::gateway::registry_exposure_row(home)?;
        let gateway_id = row.gateway_id.clone();
        let exposure = crate::mesh::gateway::expose::ExposureProvider::from_config(cfg)?;
        let mut publisher = crate::mesh::gateway::expose::ExposurePublisher::new(row)
            .with_signing(
                crate::mesh::gateway::expose::RowSigningContext::from_config(home, cfg),
            );
        let tick = publisher.tick(&registry, &exposure, Utc::now()).await?;
        if !tick.resigned {
            return Err(AppError::new(
                "REGISTRY_UNREACHABLE",
                ExitCode::BrokerUnavailable,
                tick.registry_error
                    .or(tick.exposure_error)
                    .unwrap_or_else(|| "gateway registry row was not re-signed".to_string()),
            ));
        }
        let stored = registry
            .discover()
            .await?
            .into_iter()
            .map(|(stored, _verdict)| stored)
            .find(|stored| stored.gateway_id == gateway_id)
            .ok_or_else(|| {
                AppError::new(
                    "INTERNAL",
                    ExitCode::Internal,
                    "re-signed gateway registry row was not readable",
                )
            })?;
        let signed_at = stored.signed_at.ok_or_else(|| {
            AppError::new(
                "INTERNAL",
                ExitCode::Internal,
                "re-signed gateway registry row is missing signed_at",
            )
        })?;
        let row_msg = stored.row_msg.ok_or_else(|| {
            AppError::new(
                "INTERNAL",
                ExitCode::Internal,
                "re-signed gateway registry row is missing row_msg",
            )
        })?;
        Ok(GatewayResignResult {
            gateway_id,
            signed_at,
            row_msg_sha256: sha256_hex(row_msg.as_bytes()),
        })
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn token_input(file: &str) -> Result<String, AppError> {
    if file == "-" {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .map_err(|e| AppError::new("IO", ExitCode::Internal, format!("reading token: {e}")))?;
        let token = text.trim();
        if token.is_empty() {
            return Err(AppError::new(
                "TOKEN_REQUIRED",
                ExitCode::Precondition,
                "token on stdin was empty",
            ));
        }
        return Ok(token.to_string());
    }
    let text = std::fs::read_to_string(file).map_err(|e| {
        AppError::new(
            "IO",
            ExitCode::Precondition,
            format!("reading token file {file}: {e}"),
        )
    })?;
    let token = text.trim();
    if token.is_empty() {
        return Err(AppError::new(
            "TOKEN_REQUIRED",
            ExitCode::Precondition,
            "token file was empty",
        ));
    }
    Ok(token.to_string())
}

fn write_file_0600(path: &Path, text: &str) -> Result<(), AppError> {
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| {
            AppError::new(
                "IO",
                ExitCode::Precondition,
                format!("writing {path:?}: {e}"),
            )
        })?;
    file.write_all(text.as_bytes())
        .map_err(|e| AppError::new("IO", ExitCode::Internal, format!("writing {path:?}: {e}")))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
        AppError::new(
            "IO",
            ExitCode::Internal,
            format!("setting token permissions for {path:?}: {e}"),
        )
    })
}

fn registry_input(registry: &str) -> Result<String, AppError> {
    if registry == "-" {
        let mut text = String::new();
        std::io::stdin().read_to_string(&mut text).map_err(|e| {
            AppError::new(
                "IO",
                ExitCode::Internal,
                format!("reading registry URL: {e}"),
            )
        })?;
        let url = text.trim();
        if url.is_empty() {
            return Err(AppError::new(
                "REGISTRY_URL_REQUIRED",
                ExitCode::Precondition,
                "registry URL on stdin was empty",
            ));
        }
        return Ok(url.to_string());
    }
    let url = registry.trim();
    if url.is_empty() {
        return Err(AppError::new(
            "REGISTRY_URL_REQUIRED",
            ExitCode::Precondition,
            "registry URL was empty",
        ));
    }
    Ok(url.to_string())
}

fn require_fleet_root_key(home: &A2aHome) -> Result<(), AppError> {
    let fleet_dir = home.root().join("mesh").join("fleet");
    if fleet_dir.join("root.key").exists() {
        return Ok(());
    }
    if fleet_dir.join("root.pub").exists() {
        return crate::mesh::keys::fleet_init(home).map(|_| ());
    }
    Err(AppError::new(
        "FLEET_ROOT_KEY_MISSING",
        ExitCode::Precondition,
        "this fleet-root operation must run on the machine that holds mesh/fleet/root.key",
    )
    .remedy("run `a2a mesh fleet init` on the fleet root machine, or copy registry.env there and retry"))
}

async fn apply_mesh_migrations(
    registry: &crate::mesh::registry::RegistryHandle,
) -> Result<Vec<String>, AppError> {
    let migrations = mesh_migration_files();
    let mut applied = Vec::with_capacity(migrations.len());
    for (name, sql) in migrations {
        eprintln!("a2a: applying {name}:\n{sql}");
        registry.apply_migration(sql).await?;
        applied.push(name.to_string());
    }
    Ok(applied)
}

pub const MESH_MIGRATIONS: [(&str, &str); 3] = [
    (
        "mesh_l2_0001.sql",
        include_str!("../../migrations/mesh_l2_0001.sql"),
    ),
    (
        "mesh_l3_0001.sql",
        include_str!("../../migrations/mesh_l3_0001.sql"),
    ),
    (
        "mesh_l4_0001.sql",
        include_str!("../../migrations/mesh_l4_0001.sql"),
    ),
];

fn mesh_migration_files() -> [(&'static str, &'static str); 3] {
    MESH_MIGRATIONS
}

#[cfg(test)]
fn statement_terminators(sql: &str) -> usize {
    sql.lines()
        .map(|line| line.split_once("--").map(|(sql, _)| sql).unwrap_or(line))
        .map(|line| line.matches(';').count())
        .sum()
}

fn fleet_row_json(
    home: &A2aHome,
    row_and_verdict: &(GatewayRow, RowVerdict),
    now: chrono::DateTime<Utc>,
    marks: &RowMarkStore,
    verify_cfg: &RowVerifyCfg,
    conflicts: &BTreeMap<String, String>,
) -> Value {
    let (row, verdict) = row_and_verdict;
    let state = staleness(row.last_heartbeat, now, DEFAULT_REGISTRY_HEARTBEAT_SECS);
    let mark = marks.get(&row.gateway_id);
    let stored = StoredRowColumns::from(row);
    let gateway_id = escape_untrusted(&row.gateway_id, 128).text;
    let mut flags = Vec::<String>::new();
    let mut remedies = Vec::<Value>::new();
    for flag in row_flags(&stored, mark, verify_cfg) {
        push_fleet_flag(&mut flags, &mut remedies, flag.label(), flag.remedy());
    }
    if let Some(incumbent) = conflicts.get(&row.gateway_id) {
        let incumbent = escape_untrusted(incumbent, 128).text;
        push_fleet_flag(
            &mut flags,
            &mut remedies,
            RowFlag::EndpointConflict.label(),
            &format!(
                "gateway {gateway_id} conflicts with incumbent {incumbent}; keep the incumbent endpoint and investigate this later row"
            ),
        );
    }
    if mark.is_some_and(|mark| !mark.first_signature) {
        push_fleet_flag(
            &mut flags,
            &mut remedies,
            "signature-cleared",
            "verify why this reader's first-signature bit was deliberately cleared before relying on a degraded row",
        );
    }
    if row.revoked_at.is_some() {
        push_fleet_flag(
            &mut flags,
            &mut remedies,
            "legacy-revoked-at",
            "treat legacy revoked_at as advisory only; verify the root-signed revocation verdict",
        );
    }

    let endpoint_url = row.endpoint_url.as_deref().map(|value| {
        render_fleet_field(value, 512, "endpoint", &mut flags, &mut remedies)
    });
    let owner = render_fleet_field(&row.owner, 256, "owner", &mut flags, &mut remedies);
    let version = render_fleet_field(&row.version, 128, "version", &mut flags, &mut remedies);
    let cert_fpr = row.cert_fpr.as_deref().map(|value| {
        render_fleet_field(value, 256, "cert-fpr", &mut flags, &mut remedies)
    });
    let pubkey_fpr = escape_untrusted(&row.pubkey_fpr, 256).text;
    let verdict_remedy = (*verdict != RowVerdict::ValidSigned).then(|| {
        verdict.remedy().replace("<gw>", &gateway_id)
    });
    let token_claims = row
        .row_token
        .as_deref()
        .and_then(|token| crate::mesh::keys::unverified_claims(token).ok());
    let token_expires_at = token_claims
        .as_ref()
        .and_then(|claims| DateTime::from_timestamp(claims.exp, 0));
    let days_remaining = token_expires_at.map(|expires_at| token_days_remaining(expires_at, now));
    let token_expiry_warning = days_remaining.and_then(token_expiry_warning);
    if let Some(warning) = token_expiry_warning {
        push_fleet_flag(
            &mut flags,
            &mut remedies,
            warning,
            "renew the gateway enrollment token before this warning window closes",
        );
    }
    json!({
        "verdict": verdict.label(),
        "verdict_remedy": verdict_remedy,
        "flags": flags,
        "flag_remedies": remedies,
        "fleet_id": row.fleet_id,
        "gateway_id": gateway_id,
        "owner": owner,
        "endpoint_url": endpoint_url,
        "pubkey_fpr": pubkey_fpr,
        "cert_fpr": cert_fpr,
        "version": version,
        "created_at": row.created_at,
        "last_heartbeat": row.last_heartbeat,
        "revoked_at": row.revoked_at,
        "token_expires_at": token_expires_at,
        "days_remaining": days_remaining,
        "token_expiry_warning": token_expiry_warning,
        "schema_version": row.schema_version,
        "staleness": state,
        "renewal": fleet_renewal_json(home, row, token_claims.as_ref()),
    })
}

/// The root's renewal ledger entry for this row: `null` when the root never
/// minted a renewal for it, `"installed"` once the row carries a token with the
/// ledger's `exp`, `"sent"` before that.
fn fleet_renewal_json(
    home: &A2aHome,
    row: &GatewayRow,
    row_claims: Option<&crate::mesh::keys::TokenClaims>,
) -> Value {
    // The id comes from the registry: never let it name a path.
    let safe_id = !row.gateway_id.is_empty()
        && row.gateway_id.len() <= 64
        && row
            .gateway_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'));
    let Some(entry) = safe_id
        .then(|| crate::mesh::renewal::ledger_load(home, &row.gateway_id))
        .flatten()
    else {
        return Value::Null;
    };
    let installed = row_claims.is_some_and(|claims| claims.exp == entry.exp);
    let on = if installed {
        entry.delivered_at.or(row.signed_at).unwrap_or(entry.sent_at)
    } else {
        entry.sent_at
    };
    json!({
        "state": if installed { "installed" } else { "sent" },
        "exp": entry.exp,
        "sent_at": entry.sent_at,
        "delivered_at": entry.delivered_at,
        "on": on.format("%Y-%m-%d").to_string(),
    })
}

fn human_fleet_rows(
    home: &A2aHome,
    rows: &[(GatewayRow, RowVerdict)],
    now: chrono::DateTime<Utc>,
    marks: &RowMarkStore,
    verify_cfg: &RowVerifyCfg,
    conflicts: &BTreeMap<String, String>,
) -> String {
    rows.iter()
        .map(|row| {
            let row = fleet_row_json(home, row, now, marks, verify_cfg, conflicts);
            let flags = row["flags"]
                .as_array()
                .map(|flags| {
                    flags
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default();
            let flags = if flags.is_empty() {
                String::new()
            } else {
                format!(" [{flags}]")
            };
            let mut lines = vec![format!(
                "{}{} gateway={} state={} endpoint={} owner={} version={} cert_fpr={} token_expires_at={} days_remaining={} renewal={}",
                row["verdict"].as_str().unwrap_or("UNKNOWN"),
                flags,
                row["gateway_id"].as_str().unwrap_or(""),
                row["staleness"].as_str().unwrap_or(""),
                row["endpoint_url"].as_str().unwrap_or("outbound-only"),
                row["owner"].as_str().unwrap_or(""),
                row["version"].as_str().unwrap_or(""),
                row["cert_fpr"].as_str().unwrap_or("none"),
                row["token_expires_at"].as_str().unwrap_or("unknown"),
                row["days_remaining"]
                    .as_i64()
                    .map(|days| days.to_string())
                    .as_deref()
                    .unwrap_or("unknown"),
                match (row["renewal"]["state"].as_str(), row["renewal"]["on"].as_str()) {
                    (Some(state), Some(on)) => format!("{state} {on}"),
                    _ => "\u{2014}".to_string(),
                },
            )];
            if let Some(remedy) = row["verdict_remedy"].as_str() {
                lines.push(format!(
                    "  remedy {}: {}",
                    row["verdict"].as_str().unwrap_or("verdict"),
                    remedy
                ));
            }
            if let Some(remedies) = row["flag_remedies"].as_array() {
                lines.extend(remedies.iter().filter_map(|remedy| {
                    Some(format!(
                        "  remedy {}: {}",
                        remedy.get("flag")?.as_str()?,
                        remedy.get("remedy")?.as_str()?
                    ))
                }));
            }
            lines.join("\n")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn render_fleet_field(
    value: &str,
    max_chars: usize,
    field: &str,
    flags: &mut Vec<String>,
    remedies: &mut Vec<Value>,
) -> String {
    let rendered = escape_untrusted(value, max_chars);
    if rendered.non_ascii {
        push_fleet_flag(
            flags,
            remedies,
            &format!("{field}-non-ascii"),
            "inspect the escaped value carefully and verify it through a trusted channel",
        );
    }
    if rendered.clamped {
        push_fleet_flag(
            flags,
            remedies,
            &format!("{field}-clamped"),
            "inspect the complete registry value through a bounded evidence capture before acting",
        );
    }
    rendered.text
}

fn push_fleet_flag(
    flags: &mut Vec<String>,
    remedies: &mut Vec<Value>,
    flag: &str,
    remedy: &str,
) {
    if flags.iter().any(|existing| existing == flag) {
        return;
    }
    flags.push(flag.to_string());
    remedies.push(json!({ "flag": flag, "remedy": remedy }));
}

fn token_days_remaining(expires_at: DateTime<Utc>, now: DateTime<Utc>) -> i64 {
    let seconds = expires_at.timestamp().saturating_sub(now.timestamp());
    if seconds >= 0 {
        seconds.saturating_add(86_399) / 86_400
    } else {
        seconds.div_euclid(86_400)
    }
}

fn token_expiry_warning(days_remaining: i64) -> Option<&'static str> {
    match days_remaining {
        i64::MIN..=-1 => Some("TOKEN_EXPIRED"),
        0..=7 => Some("T-7"),
        8..=14 => Some("T-14"),
        15..=30 => Some("T-30"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{statement_terminators, MESH_MIGRATIONS};

    #[test]
    fn mesh_migrations_are_sorted_by_name() {
        assert_eq!(
            MESH_MIGRATIONS.map(|(name, _)| name),
            [
                "mesh_l2_0001.sql",
                "mesh_l3_0001.sql",
                "mesh_l4_0001.sql"
            ]
        );
    }

    #[test]
    fn mesh_migrations_each_contain_one_statement() {
        for (name, sql) in MESH_MIGRATIONS {
            assert_eq!(statement_terminators(sql), 1, "{name}");
            assert!(sql.trim_end().ends_with(';'), "{name}");
        }
    }
}
