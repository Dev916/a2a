//! `a2a gc install-schedule [--daily HH:MM] [--all]` / `uninstall-schedule`
//! (a2a-azd) — run `a2a gc` once a day as a per-user LaunchAgent (macOS) or
//! systemd user timer (Linux).
//!
//! Nothing else reclaims finished workers and `mesh/peers`, which pile up by
//! the hundreds a day. This mirrors `a2a mesh gateway install-service` — same
//! `dev.a2a.*` label scheme, same plist and unit rendering, same
//! `A2A_TEST_SKIP_SERVICE_RELOAD=1` seam, same output shape — with a calendar
//! trigger in place of `KeepAlive`.
//!
//! **`--home` is passed through whenever the home is not the default**, whether
//! it was chosen with `--home` or with `A2A_HOME`: launchd and systemd start the
//! job with neither, so a schedule installed for a relocated home would
//! otherwise sweep `~/.a2a`.
//!
//! **No `--all` by default.** launchd has no `A2A_OWNER`, so a scheduled `gc`
//! sweeps unowned workers, peers and mesh checkouts only; `--all` opts in to
//! everybody's terminal workers, exactly as it does on the command line.

use crate::home::A2aHome;
use crate::output::{AppError, ExitCode, Outcome};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// launchd label; also the plist's file stem.
pub const LABEL: &str = "dev.a2a.gc";
/// systemd user unit stem: `a2a-gc.service` + `a2a-gc.timer`.
#[cfg(any(target_os = "linux", test))]
const SYSTEMD_STEM: &str = "a2a-gc";
pub const DEFAULT_DAILY: &str = "04:17";
const LOG_FILE: &str = "gc.log";

/// A wall-clock time of day, parsed from `HH:MM` (24-hour).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Daily {
    pub hour: u8,
    pub minute: u8,
}

impl std::fmt::Display for Daily {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:02}:{:02}", self.hour, self.minute)
    }
}

/// clap value parser for `--daily`.
pub fn parse_daily(s: &str) -> Result<Daily, String> {
    let bad = || format!("`{s}` is not a time of day as HH:MM (00:00-23:59)");
    let (h, m) = s.split_once(':').ok_or_else(bad)?;
    if h.is_empty() || h.len() > 2 || m.len() != 2 {
        return Err(bad());
    }
    if !h.bytes().chain(m.bytes()).all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let hour: u8 = h.parse().map_err(|_| bad())?;
    let minute: u8 = m.parse().map_err(|_| bad())?;
    if hour > 23 || minute > 59 {
        return Err(bad());
    }
    Ok(Daily { hour, minute })
}

pub fn install(home: &A2aHome, daily: Daily, all: bool, _quiet: bool) -> Result<Outcome, AppError> {
    let exe = std::env::current_exe().map_err(|e| {
        AppError::new(
            "GC_SCHEDULE",
            ExitCode::Internal,
            format!("resolving current executable: {e}"),
        )
    })?;
    let user_home = user_home()?;
    let home_flag = if is_default_home(home, &user_home) {
        None
    } else {
        Some(home.root().to_path_buf())
    };
    let logs = home.root().join("logs");
    crate::home::create_dir_0700(&logs).map_err(|e| io_error(&logs, e))?;
    let log_path = logs.join(LOG_FILE);
    let args = gc_args(&exe, home_flag.as_deref(), all);
    let reload_skipped = reload_skipped();
    let platform = install_for_platform(&user_home, &args, &log_path, daily, reload_skipped)?;
    Ok(Outcome::from(json!({
        "installed": true,
        "path": platform.path,
        "status_command": platform.status_command,
        "reload_skipped": reload_skipped,
        "daily": daily.to_string(),
        "all": all,
    })))
}

pub fn uninstall(_home: &A2aHome, quiet: bool) -> Result<Outcome, AppError> {
    let reload_skipped = reload_skipped();
    let platform = uninstall_for_platform(&user_home()?, reload_skipped)?;
    if !quiet {
        eprintln!("a2a: removed {}", platform.path.display());
        eprintln!("a2a: status command: {}", platform.status_command);
    }
    Ok(Outcome::from(json!({
        "uninstalled": true,
        "path": platform.path,
        "status_command": platform.status_command,
        "reload_skipped": reload_skipped,
    })))
}

struct ScheduleInstall {
    path: PathBuf,
    status_command: &'static str,
}

/// The same seam `mesh gateway install-service` honours: write the files, but
/// never touch launchctl/systemctl.
fn reload_skipped() -> bool {
    std::env::var("A2A_TEST_SKIP_SERVICE_RELOAD")
        .ok()
        .is_some_and(|value| value == "1")
}

fn user_home() -> Result<PathBuf, AppError> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| schedule_error("HOME is not set"))
}

/// Would `a2a gc` with no `--home` and no `A2A_HOME` land on this home?
fn is_default_home(home: &A2aHome, user_home: &Path) -> bool {
    let default = user_home.join(".a2a");
    let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    canon(home.root()) == canon(&default)
}

fn gc_args(exe: &Path, home_arg: Option<&Path>, all: bool) -> Vec<PathBuf> {
    let mut args = vec![exe.to_path_buf()];
    if let Some(home) = home_arg {
        args.push(PathBuf::from("--home"));
        args.push(home.to_path_buf());
    }
    args.push(PathBuf::from("gc"));
    if all {
        args.push(PathBuf::from("--all"));
    }
    args
}

// ------------------------------------------------------------------- macOS

#[cfg(target_os = "macos")]
fn install_for_platform(
    user_home: &Path,
    args: &[PathBuf],
    log_path: &Path,
    daily: Daily,
    reload_skipped: bool,
) -> Result<ScheduleInstall, AppError> {
    let path = plist_path(user_home);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| io_error(parent, e))?;
    }
    std::fs::write(&path, launch_agent_plist(args, log_path, daily))
        .map_err(|e| io_error(&path, e))?;
    if !reload_skipped {
        let uid = nix::unistd::Uid::current().as_raw().to_string();
        let target = format!("gui/{uid}");
        let service = format!("{target}/{LABEL}");
        bootout_if_loaded(&service)?;
        let bootstrap = Command::new("launchctl")
            .arg("bootstrap")
            .arg(&target)
            .arg(&path)
            .status()
            .map_err(|e| schedule_error(format!("running launchctl bootstrap: {e}")))?;
        if !bootstrap.success() {
            let load = Command::new("launchctl")
                .args(["load", "-w"])
                .arg(&path)
                .status()
                .map_err(|e| schedule_error(format!("running launchctl load -w: {e}")))?;
            if !load.success() {
                return Err(schedule_error(format!(
                    "launchctl bootstrap exited with {bootstrap}; launchctl load -w exited with {load}"
                )));
            }
        }
    }
    Ok(ScheduleInstall {
        path,
        status_command: "launchctl print gui/$UID/dev.a2a.gc",
    })
}

#[cfg(target_os = "macos")]
fn uninstall_for_platform(
    user_home: &Path,
    reload_skipped: bool,
) -> Result<ScheduleInstall, AppError> {
    let path = plist_path(user_home);
    if !reload_skipped {
        let uid = nix::unistd::Uid::current().as_raw().to_string();
        bootout_if_loaded(&format!("gui/{uid}/{LABEL}"))?;
    }
    remove_if_present(&path)?;
    Ok(ScheduleInstall {
        path,
        status_command: "launchctl print gui/$UID/dev.a2a.gc",
    })
}

#[cfg(target_os = "macos")]
fn plist_path(user_home: &Path) -> PathBuf {
    user_home
        .join("Library/LaunchAgents")
        .join(format!("{LABEL}.plist"))
}

#[cfg(target_os = "macos")]
fn bootout_if_loaded(service: &str) -> Result<(), AppError> {
    let loaded = Command::new("launchctl")
        .args(["print", service])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| schedule_error(format!("running launchctl print: {e}")))?;
    if !loaded.success() {
        return Ok(());
    }
    let status = Command::new("launchctl")
        .args(["bootout", service])
        .status()
        .map_err(|e| schedule_error(format!("running launchctl bootout: {e}")))?;
    if !status.success() {
        return Err(schedule_error(format!(
            "launchctl bootout exited with {status}"
        )));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn launch_agent_plist(args: &[PathBuf], log_path: &Path, daily: Daily) -> String {
    let mut plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array>
"#
    );
    for arg in args {
        plist.push_str("    <string>");
        plist.push_str(&xml_escape(&arg.to_string_lossy()));
        plist.push_str("</string>\n");
    }
    let log = xml_escape(&log_path.to_string_lossy());
    plist.push_str(&format!(
        r#"  </array>
  <key>StartCalendarInterval</key>
  <dict>
    <key>Hour</key>
    <integer>{}</integer>
    <key>Minute</key>
    <integer>{}</integer>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>StandardOutPath</key>
  <string>{log}</string>
  <key>StandardErrorPath</key>
  <string>{log}</string>
</dict>
</plist>
"#,
        daily.hour, daily.minute
    ));
    plist
}

#[cfg(any(target_os = "macos", test))]
fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

// ------------------------------------------------------------------- Linux

#[cfg(any(target_os = "linux", test))]
fn systemd_dir(user_home: &Path) -> PathBuf {
    user_home.join(".config/systemd/user")
}

#[cfg(any(target_os = "linux", test))]
fn write_systemd_units(
    user_home: &Path,
    args: &[PathBuf],
    log_path: &Path,
    daily: Daily,
) -> Result<PathBuf, AppError> {
    let dir = systemd_dir(user_home);
    std::fs::create_dir_all(&dir).map_err(|e| io_error(&dir, e))?;
    let service = dir.join(format!("{SYSTEMD_STEM}.service"));
    std::fs::write(&service, systemd_service(args, log_path)).map_err(|e| io_error(&service, e))?;
    let timer = dir.join(format!("{SYSTEMD_STEM}.timer"));
    std::fs::write(&timer, systemd_timer(daily)).map_err(|e| io_error(&timer, e))?;
    Ok(timer)
}

#[cfg(any(target_os = "linux", test))]
fn remove_systemd_units(user_home: &Path) -> Result<PathBuf, AppError> {
    let dir = systemd_dir(user_home);
    remove_if_present(&dir.join(format!("{SYSTEMD_STEM}.service")))?;
    let timer = dir.join(format!("{SYSTEMD_STEM}.timer"));
    remove_if_present(&timer)?;
    Ok(timer)
}

#[cfg(target_os = "linux")]
fn install_for_platform(
    user_home: &Path,
    args: &[PathBuf],
    log_path: &Path,
    daily: Daily,
    reload_skipped: bool,
) -> Result<ScheduleInstall, AppError> {
    let path = write_systemd_units(user_home, args, log_path, daily)?;
    if !reload_skipped {
        run_systemctl(&["--user", "daemon-reload"])?;
        run_systemctl(&["--user", "enable", "--now", "a2a-gc.timer"])?;
    }
    Ok(ScheduleInstall {
        path,
        status_command: "systemctl --user list-timers a2a-gc.timer",
    })
}

#[cfg(target_os = "linux")]
fn uninstall_for_platform(
    user_home: &Path,
    reload_skipped: bool,
) -> Result<ScheduleInstall, AppError> {
    if !reload_skipped {
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", "a2a-gc.timer"])
            .stdout(Stdio::null())
            .status();
    }
    let path = remove_systemd_units(user_home)?;
    if !reload_skipped {
        run_systemctl(&["--user", "daemon-reload"])?;
    }
    Ok(ScheduleInstall {
        path,
        status_command: "systemctl --user list-timers a2a-gc.timer",
    })
}

#[cfg(target_os = "linux")]
fn run_systemctl(args: &[&str]) -> Result<(), AppError> {
    let status = Command::new("systemctl")
        .args(args)
        .status()
        .map_err(|e| schedule_error(format!("running systemctl: {e}")))?;
    if !status.success() {
        return Err(schedule_error(format!(
            "systemctl {} exited with {status}",
            args.join(" ")
        )));
    }
    Ok(())
}

/// A oneshot: the timer starts it, it runs `gc` once, it exits.
#[cfg(any(target_os = "linux", test))]
fn systemd_service(args: &[PathBuf], log_path: &Path) -> String {
    format!(
        "[Unit]\nDescription=a2a gc (reclaim finished workers)\n\n[Service]\nType=oneshot\nExecStart={}\nStandardOutput=append:{}\nStandardError=append:{}\n",
        args.iter()
            .map(|arg| systemd_quote(&arg.to_string_lossy()))
            .collect::<Vec<_>>()
            .join(" "),
        systemd_quote(&log_path.to_string_lossy()),
        systemd_quote(&log_path.to_string_lossy())
    )
}

/// `OnStartupSec` is the LaunchAgent's `RunAtLoad` (a user manager starts at
/// login); `Persistent` catches a run missed while the machine was off.
#[cfg(any(target_os = "linux", test))]
fn systemd_timer(daily: Daily) -> String {
    format!(
        "[Unit]\nDescription=Daily a2a gc\n\n[Timer]\nOnCalendar=*-*-* {daily}:00\nOnStartupSec=2min\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
    )
}

#[cfg(any(target_os = "linux", test))]
fn systemd_quote(text: &str) -> String {
    if text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':' | b'='))
    {
        return text.to_string();
    }
    let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

// ------------------------------------------------------------------- other

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn install_for_platform(
    _user_home: &Path,
    _args: &[PathBuf],
    _log_path: &Path,
    _daily: Daily,
    _reload_skipped: bool,
) -> Result<ScheduleInstall, AppError> {
    Err(schedule_error("gc schedule install is supported on macOS and Linux"))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn uninstall_for_platform(
    _user_home: &Path,
    _reload_skipped: bool,
) -> Result<ScheduleInstall, AppError> {
    Err(schedule_error("gc schedule uninstall is supported on macOS and Linux"))
}

fn remove_if_present(path: &Path) -> Result<(), AppError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_error(path, e)),
    }
}

fn schedule_error(message: impl Into<String>) -> AppError {
    AppError::new("GC_SCHEDULE", ExitCode::Precondition, message)
}

fn io_error(path: &Path, e: std::io::Error) -> AppError {
    AppError::new("IO", ExitCode::Internal, format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daily_parses_hh_mm_and_refuses_everything_else() {
        assert_eq!(parse_daily("04:17"), Ok(Daily { hour: 4, minute: 17 }));
        assert_eq!(parse_daily("4:05"), Ok(Daily { hour: 4, minute: 5 }));
        assert_eq!(parse_daily("23:59"), Ok(Daily { hour: 23, minute: 59 }));
        for bad in ["24:00", "04:60", "4", "", ":17", "04:7", "04:17:00", "+4:17", "noon"] {
            assert!(parse_daily(bad).is_err(), "{bad} should be refused");
        }
        assert_eq!(parse_daily(DEFAULT_DAILY).unwrap().to_string(), "04:17");
    }

    #[test]
    fn plist_matches_the_hand_written_launch_agent_shape() {
        let args = gc_args(Path::new("/u/.local/bin/a2a"), None, true);
        let text = launch_agent_plist(
            &args,
            Path::new("/u/.a2a/logs/gc.log"),
            parse_daily("04:17").unwrap(),
        );
        assert_eq!(
            text,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>dev.a2a.gc</string>
  <key>ProgramArguments</key>
  <array>
    <string>/u/.local/bin/a2a</string>
    <string>gc</string>
    <string>--all</string>
  </array>
  <key>StartCalendarInterval</key>
  <dict>
    <key>Hour</key>
    <integer>4</integer>
    <key>Minute</key>
    <integer>17</integer>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/u/.a2a/logs/gc.log</string>
  <key>StandardErrorPath</key>
  <string>/u/.a2a/logs/gc.log</string>
</dict>
</plist>
"#
        );
    }

    #[test]
    fn systemd_units_render_a_oneshot_and_a_daily_timer() {
        let tmp = tempfile::tempdir().unwrap();
        let args = gc_args(
            Path::new("/u/bin/a2a"),
            Some(Path::new("/u/my home")),
            true,
        );
        let timer = write_systemd_units(
            tmp.path(),
            &args,
            Path::new("/u/my home/logs/gc.log"),
            parse_daily("03:30").unwrap(),
        )
        .unwrap();
        assert_eq!(timer, tmp.path().join(".config/systemd/user/a2a-gc.timer"));
        let service =
            std::fs::read_to_string(tmp.path().join(".config/systemd/user/a2a-gc.service"))
                .unwrap();
        assert!(service.contains("Type=oneshot\n"), "{service}");
        assert!(
            service.contains("ExecStart=/u/bin/a2a --home \"/u/my home\" gc --all\n"),
            "{service}"
        );
        assert!(
            service.contains("StandardOutput=append:\"/u/my home/logs/gc.log\"\n"),
            "{service}"
        );
        let timer_text = std::fs::read_to_string(&timer).unwrap();
        assert!(timer_text.contains("OnCalendar=*-*-* 03:30:00\n"), "{timer_text}");
        assert!(timer_text.contains("Persistent=true\n"), "{timer_text}");
        assert!(timer_text.contains("WantedBy=timers.target\n"), "{timer_text}");

        assert_eq!(remove_systemd_units(tmp.path()).unwrap(), timer);
        assert!(!timer.exists());
        assert!(!tmp.path().join(".config/systemd/user/a2a-gc.service").exists());
        // Idempotent: removing what is not there is not an error.
        remove_systemd_units(tmp.path()).unwrap();
    }
}
