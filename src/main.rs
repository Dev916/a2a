use a2a::cli::{
    BrokerCmd, Cli, Cmd, ConfigCmd, GcCmd, MeshCmd, MeshCommandCmd, MeshFleetCmd, MeshGatewayCmd,
    MeshWorkCmd, ObserveCmd, SyncCmd,
};
use a2a::home::A2aHome;
use a2a::output::{emit_err, emit_ok, AppError, ExitCode, Outcome};
use clap::Parser;

fn main() {
    let cli = Cli::parse(); // clap exits 2 on usage errors
                            // The shim is not a user-facing command: it never emits an envelope, and it
                            // owns the process until the codex child it supervises is done.
    if let Cmd::ExecShim {
        worker_dir,
        epoch,
        prompt_file,
        argv,
    } = &cli.cmd
    {
        a2a::exec::shim_main(worker_dir, *epoch, prompt_file, argv);
    }
    let cmd_name = command_name(&cli.cmd);
    // `observe snapshot` is itself a raw Snapshot JSON producer. Its local
    // `--json` spelling shares clap's global JSON argument id, so do not wrap
    // that document in the ordinary command envelope.
    let envelope_json = cli.global.json
        && !matches!(
            &cli.cmd,
            Cmd::Observe {
                cmd: ObserveCmd::Snapshot { .. }
            }
        );
    let code = match run(&cli) {
        // A command can succeed and still exit nonzero: `status` on a failed
        // worker answered the question correctly (exit 4, full payload).
        Ok(out) => {
            emit_ok(envelope_json, cmd_name, out.data);
            out.exit as i32
        }
        Err(e) => emit_err(cli.global.json, cmd_name, &e),
    };
    std::process::exit(code);
}

fn command_name(cmd: &Cmd) -> &'static str {
    match cmd {
        Cmd::SelftestError => "__selftest-error",
        Cmd::ExecShim { .. } => "__exec-shim",
        Cmd::Spawn(_) => "spawn",
        Cmd::Status { .. } => "status",
        Cmd::Ls { .. } => "ls",
        Cmd::Tail { .. } => "tail",
        Cmd::Result { .. } => "result",
        Cmd::Wait { .. } => "wait",
        Cmd::Send { .. } => "send",
        Cmd::Interrupt { .. } => "interrupt",
        Cmd::Kill { .. } => "kill",
        Cmd::Resume { .. } => "resume",
        Cmd::Gc { cmd, .. } => match cmd {
            None => "gc",
            Some(GcCmd::InstallSchedule { .. }) => "gc install-schedule",
            Some(GcCmd::UninstallSchedule) => "gc uninstall-schedule",
        },
        Cmd::Doctor => "doctor",
        Cmd::Update { .. } => "update",
        Cmd::Config { cmd } => match cmd {
            ConfigCmd::Show { .. } => "config show",
            ConfigCmd::AddRoot { .. } => "config add-root",
            ConfigCmd::RemoveRoot { .. } => "config remove-root",
            ConfigCmd::PruneRoots => "config prune-roots",
        },
        Cmd::Broker { cmd } => match cmd {
            BrokerCmd::Run { .. } => "broker run",
            BrokerCmd::Status => "broker status",
            BrokerCmd::Shutdown => "broker shutdown",
            BrokerCmd::Restart => "broker restart",
            BrokerCmd::ResetBreaker => "broker reset-breaker",
        },
        Cmd::BrokerCall { .. } => "__broker-call",
        Cmd::Sync { cmd } => match cmd {
            SyncCmd::Skills { .. } => "sync skills",
            SyncCmd::Mcp { .. } => "sync mcp",
        },
        Cmd::Verify { .. } => "verify",
        Cmd::Respawn { .. } => "respawn",
        Cmd::GenSkills { .. } => "__gen-skills",
        Cmd::Mesh { cmd } => match cmd {
            MeshCmd::Register(_) => "mesh register",
            MeshCmd::Heartbeat { .. } => "mesh heartbeat",
            MeshCmd::Retire(_) => "mesh retire",
            MeshCmd::Status { .. } => "mesh status",
            MeshCmd::Post { .. } => "mesh post",
            MeshCmd::Feed { .. } => "mesh feed",
            MeshCmd::Note { .. } => "mesh note",
            MeshCmd::Inbox { .. } => "mesh inbox",
            MeshCmd::Roster { .. } => "mesh roster",
            MeshCmd::Inject { .. } => "mesh inject",
            MeshCmd::Hooks { .. } => "mesh hooks",
            MeshCmd::Links => "mesh links",
            MeshCmd::Fleet { cmd } => match cmd {
                MeshFleetCmd::Init { .. } => "mesh fleet init",
                MeshFleetCmd::Ls { .. } => "mesh fleet ls",
                MeshFleetCmd::ForgetSigned { .. } => "mesh fleet forget-signed",
                MeshFleetCmd::ClearSignature { .. } => "mesh fleet clear-signature",
                MeshFleetCmd::Migrate => "mesh fleet migrate",
                MeshFleetCmd::Revoke { .. } => "mesh fleet revoke",
                MeshFleetCmd::Enroll { .. } => "mesh fleet enroll",
                MeshFleetCmd::RotateRoot { .. } => "mesh fleet rotate-root",
                MeshFleetCmd::RotationStatus { .. } => "mesh fleet rotation-status",
                MeshFleetCmd::SetRegistry { .. } => "mesh fleet set-registry",
                MeshFleetCmd::HardeningStatus { .. } => "mesh fleet hardening-status",
                MeshFleetCmd::Renew { .. } => "mesh fleet renew",
            },
            MeshCmd::Gateway { cmd } => match cmd {
                MeshGatewayCmd::Run { .. } => "mesh gateway run",
                MeshGatewayCmd::Status => "mesh gateway status",
                MeshGatewayCmd::Stop => "mesh gateway stop",
                MeshGatewayCmd::InstallService => "mesh gateway install-service",
                MeshGatewayCmd::UninstallService => "mesh gateway uninstall-service",
                MeshGatewayCmd::Identity => "mesh gateway identity",
                MeshGatewayCmd::InstallToken { .. } => "mesh gateway install-token",
                MeshGatewayCmd::InstallRootNext { .. } => "mesh gateway install-root-next",
                MeshGatewayCmd::Resign => "mesh gateway resign",
                MeshGatewayCmd::Renew { .. } => "mesh gateway renew",
            },
            MeshCmd::Work { cmd } => match cmd {
                MeshWorkCmd::Send(_) => "mesh work send",
                MeshWorkCmd::Offer(_) => "mesh work offer",
                MeshWorkCmd::List => "mesh work list",
                MeshWorkCmd::Show { .. } => "mesh work show",
                MeshWorkCmd::Approve { .. } => "mesh work approve",
                MeshWorkCmd::Decline { .. } => "mesh work decline",
                MeshWorkCmd::Cancel { .. } => "mesh work cancel",
                MeshWorkCmd::Status { .. } => "mesh work status",
                MeshWorkCmd::Ack { .. } => "mesh work ack",
                MeshWorkCmd::Diff { .. } => "mesh work diff",
                MeshWorkCmd::RetryPush { .. } => "mesh work retry-push",
                MeshWorkCmd::Release { .. } => "mesh work release",
                MeshWorkCmd::Reject { .. } => "mesh work reject",
                MeshWorkCmd::Reopen { .. } => "mesh work reopen",
            },
            MeshCmd::Command { cmd } => match cmd {
                MeshCommandCmd::Grant { .. } => "mesh command grant",
                MeshCommandCmd::Revoke { .. } => "mesh command revoke",
                MeshCommandCmd::List => "mesh command list",
                MeshCommandCmd::Send { .. } => "mesh command send",
                MeshCommandCmd::Log => "mesh command log",
            },
        },
        Cmd::Observe { cmd } => match cmd {
            ObserveCmd::Serve { .. } => "observe serve",
            ObserveCmd::Tail { .. } => "observe tail",
            ObserveCmd::Snapshot { .. } => "observe snapshot",
        },
    }
}

fn run(cli: &Cli) -> Result<Outcome, AppError> {
    match &cli.cmd {
        Cmd::SelftestError => Err(AppError::new(
            "SELFTEST",
            ExitCode::Precondition,
            "canned error",
        )),
        Cmd::ExecShim { .. } => unreachable!("__exec-shim diverges before dispatch"),
        Cmd::Spawn(args) => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            a2a::commands::spawn::run(&home, args, cli.global.json, cli.global.quiet)
                .map(Outcome::from)
        }
        Cmd::Status { id, broker } => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            a2a::commands::status::run(
                &home,
                id.as_deref(),
                *broker,
                cli.global.json,
                cli.global.quiet,
            )
        }
        Cmd::Ls { all } => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            a2a::commands::ls::run(&home, *all, cli.global.json, cli.global.quiet)
        }
        Cmd::Tail {
            id,
            since,
            raw,
            follow,
            timeout,
        } => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            // The default bound is `wait`'s, for the same reason: a follow that
            // can block forever is one an orchestrator cannot supervise.
            let follow = follow.then(|| a2a::commands::tail::Follow {
                timeout: timeout.unwrap_or(a2a::commands::wait::DEFAULT_TIMEOUT),
            });
            a2a::commands::tail::run(
                &home,
                id,
                *since,
                *raw,
                follow,
                cli.global.json,
                cli.global.quiet,
            )
        }
        Cmd::Result { id } => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            a2a::commands::result::run(&home, id, cli.global.json, cli.global.quiet)
        }
        Cmd::Wait {
            ids,
            until,
            timeout,
        } => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            a2a::commands::wait::run(
                &home,
                ids,
                *until,
                timeout.unwrap_or(a2a::commands::wait::DEFAULT_TIMEOUT),
                cli.global.json,
                cli.global.quiet,
            )
        }
        Cmd::Send {
            id,
            message,
            queue_only,
            from,
            kind,
            force,
        } => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            a2a::commands::send::run(
                &home,
                id,
                message,
                from,
                (*kind).into(),
                *queue_only,
                *force,
                cli.global.json,
                cli.global.quiet,
            )
        }
        Cmd::Interrupt { id, force } => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            a2a::commands::interrupt::run(&home, id, *force, cli.global.json, cli.global.quiet)
        }
        Cmd::Kill { id, force } => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            a2a::commands::kill::run(&home, id, *force, cli.global.json, cli.global.quiet)
        }
        Cmd::Resume { id, message, force } => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            a2a::commands::resume::run(
                &home,
                id,
                message.as_deref(),
                *force,
                cli.global.json,
                cli.global.quiet,
            )
        }
        Cmd::Gc {
            cmd: Some(GcCmd::InstallSchedule { daily, all }),
            ..
        } => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            a2a::commands::gc_schedule::install(&home, *daily, *all, cli.global.quiet)
        }
        Cmd::Gc {
            cmd: Some(GcCmd::UninstallSchedule),
            ..
        } => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            a2a::commands::gc_schedule::uninstall(&home, cli.global.quiet)
        }
        Cmd::Gc {
            cmd: None,
            age,
            dry_run,
            all,
            force,
        } => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            a2a::commands::gc::run(
                &home,
                *age,
                *dry_run,
                *all,
                *force,
                cli.global.json,
                cli.global.quiet,
            )
        }
        // The one command that resolves its own home: a layout mismatch is a
        // finding doctor must report, not an error that stops it running.
        Cmd::Doctor => a2a::commands::doctor::run(
            cli.global.home.as_deref(),
            cli.global.json,
            cli.global.quiet,
        ),
        Cmd::Update { check, channel } => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            let (cfg, _, warnings) = a2a::config::load(&home)?;
            if !cli.global.quiet {
                for warning in warnings {
                    eprintln!("a2a: warning: {warning}");
                }
            }
            a2a::commands::update::run(
                &home,
                &cfg,
                *channel,
                *check,
                cli.global.json,
                cli.global.quiet,
            )
            .map(Outcome::from)
        }
        Cmd::Config { cmd } => match cmd {
            ConfigCmd::Show { origin } => {
                let home = A2aHome::resolve(cli.global.home.as_deref())?;
                a2a::commands::config_show::run(&home, *origin, cli.global.quiet).map(Outcome::from)
            }
            ConfigCmd::AddRoot { path } => {
                let home = A2aHome::resolve(cli.global.home.as_deref())?;
                a2a::commands::config_roots::run(&home, path, cli.global.json, cli.global.quiet)
                    .map(Outcome::from)
            }
            ConfigCmd::RemoveRoot { path } => {
                let home = A2aHome::resolve(cli.global.home.as_deref())?;
                a2a::commands::config_roots::run_remove(
                    &home,
                    path,
                    cli.global.json,
                    cli.global.quiet,
                )
                .map(Outcome::from)
            }
            ConfigCmd::PruneRoots => {
                let home = A2aHome::resolve(cli.global.home.as_deref())?;
                a2a::commands::config_roots::run_prune(&home, cli.global.json, cli.global.quiet)
                    .map(Outcome::from)
            }
        },
        Cmd::Broker { cmd } => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            match cmd {
                // The ONE async command: everything else in this table is
                // synchronous, and stays that way (Global Constraints).
                BrokerCmd::Run { foreground } => {
                    a2a::commands::broker_cmd::run(&home, *foreground, cli.global.quiet)
                }
                BrokerCmd::Status => a2a::commands::broker_cmd::status(&home, cli.global.quiet),
                BrokerCmd::Shutdown => a2a::commands::broker_cmd::shutdown(&home),
                BrokerCmd::Restart => a2a::commands::broker_cmd::restart(&home, cli.global.quiet),
                BrokerCmd::ResetBreaker => {
                    a2a::commands::broker_cmd::reset_breaker(&home, cli.global.quiet)
                }
            }
        }
        Cmd::BrokerCall { op, params } => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            a2a::commands::broker_cmd::call(&home, op, params.as_deref())
        }
        Cmd::Sync { cmd } => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            match cmd {
                SyncCmd::Skills {
                    dry_run,
                    claude_config_dir,
                } => a2a::commands::sync_cmd::skills(
                    &home,
                    *dry_run,
                    claude_config_dir.as_deref(),
                    cli.global.json,
                    cli.global.quiet,
                ),
                SyncCmd::Mcp {
                    dry_run,
                    claude_config_dir,
                    migrate_untrack,
                } => a2a::commands::sync_cmd::mcp(
                    &home,
                    *dry_run,
                    *migrate_untrack,
                    claude_config_dir.as_deref(),
                    cli.global.json,
                    cli.global.quiet,
                ),
            }
        }
        Cmd::Verify {
            id,
            force_verify,
            timeout,
        } => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            a2a::commands::verify::run(
                &home,
                id,
                *force_verify,
                timeout.unwrap_or(a2a::commands::verify::DEFAULT_TIMEOUT),
                cli.global.json,
                cli.global.quiet,
            )
        }
        Cmd::Respawn { id, brief, force } => {
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            a2a::commands::respawn::run(
                &home,
                id,
                brief.as_deref(),
                *force,
                cli.global.json,
                cli.global.quiet,
            )
        }
        // No `A2aHome::resolve`: this command renders repo artifacts under
        // `--out` and has no business touching a home tree at all.
        Cmd::GenSkills { out, check } => {
            a2a::commands::gen_skills::run(out, *check, cli.global.json, cli.global.quiet)
        }
        Cmd::Mesh { cmd } => {
            if let MeshCmd::Hooks { print } = cmd {
                return a2a::commands::mesh_cmd::run_hooks(*print);
            }
            let home = A2aHome::resolve(cli.global.home.as_deref())?;
            let (cfg, _, warnings) = a2a::config::load(&home)?;
            if !cli.global.quiet {
                for warning in warnings {
                    eprintln!("a2a: warning: {warning}");
                }
            }
            a2a::commands::mesh_cmd::run(
                &home,
                &cfg,
                cli.global.home.as_deref(),
                cmd,
                cli.global.json,
                cli.global.quiet,
            )
        }
        Cmd::Observe { cmd } => match cmd {
            ObserveCmd::Serve {
                home,
                bind,
                port,
                token,
                token_file,
                tls,
                planes,
            } => a2a::commands::observe::serve(
                home.as_deref().or(cli.global.home.as_deref()),
                *bind,
                *port,
                token.as_deref(),
                token_file.as_deref(),
                *tls,
                planes.as_deref(),
            ),
            ObserveCmd::Tail { home, from, planes } => a2a::commands::observe::tail(
                home.as_deref().or(cli.global.home.as_deref()),
                from.as_deref(),
                planes.as_deref(),
            ),
            ObserveCmd::Snapshot { home, json } => a2a::commands::observe::snapshot(
                home.as_deref().or(cli.global.home.as_deref()),
                *json,
            ),
        },
    }
}
