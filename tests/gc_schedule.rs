//! `a2a gc install-schedule` / `uninstall-schedule` (a2a-azd).
//!
//! Every test here runs with a fake `HOME` and either
//! `A2A_TEST_SKIP_SERVICE_RELOAD=1` or a fake `launchctl` first on `PATH`: the
//! label is `dev.a2a.gc`, and a real `launchctl bootout gui/$UID/dev.a2a.gc`
//! would unload the operator's live schedule no matter what `HOME` says.
mod common;

use serde_json::Value;
use std::path::Path;

#[cfg(target_os = "macos")]
use std::os::unix::fs::PermissionsExt;

fn schedule_cmd(home: &Path, work: &Path, fake_home: &Path, args: &[&str]) -> assert_cmd::Command {
    let mut cmd = common::a2a(home, work);
    cmd.env("HOME", fake_home)
        .env("A2A_TEST_SKIP_SERVICE_RELOAD", "1")
        .arg("--json")
        .arg("--home")
        .arg(home)
        .arg("gc")
        .args(args);
    cmd
}

fn json(out: &assert_cmd::assert::Assert) -> Value {
    serde_json::from_slice(&out.get_output().stdout).unwrap()
}

struct Tree {
    _tmp: tempfile::TempDir,
    fake_home: std::path::PathBuf,
    a2a_home: std::path::PathBuf,
    work: std::path::PathBuf,
}

fn tree() -> Tree {
    let tmp = tempfile::tempdir().unwrap();
    let fake_home = tmp.path().join("fake-home");
    let a2a_home = tmp.path().join("a2a-home");
    let work = tmp.path().join("work");
    for d in [&fake_home, &a2a_home, &work] {
        std::fs::create_dir_all(d).unwrap();
    }
    Tree {
        _tmp: tmp,
        fake_home,
        a2a_home,
        work,
    }
}

#[cfg(target_os = "macos")]
#[test]
fn install_schedule_writes_daily_launch_agent_with_home_and_skip_report() {
    let t = tree();
    let out = schedule_cmd(&t.a2a_home, &t.work, &t.fake_home, &["install-schedule"])
        .assert()
        .success();
    let v = json(&out);
    assert_eq!(v["command"], "gc install-schedule");
    assert_eq!(v["data"]["installed"], true);
    assert_eq!(v["data"]["reload_skipped"], true);
    assert_eq!(v["data"]["daily"], "04:17");
    assert_eq!(v["data"]["all"], false);
    assert_eq!(
        v["data"]["status_command"],
        "launchctl print gui/$UID/dev.a2a.gc"
    );
    let plist = t.fake_home.join("Library/LaunchAgents/dev.a2a.gc.plist");
    assert_eq!(
        v["data"]["path"].as_str(),
        Some(plist.to_string_lossy().as_ref())
    );

    let text = std::fs::read_to_string(&plist).unwrap();
    let exe = assert_cmd::cargo::cargo_bin("a2a");
    assert!(text.contains("<string>dev.a2a.gc</string>"), "{text}");
    assert!(text.contains(&format!("<string>{}</string>", exe.display())), "{text}");
    assert!(text.contains("<string>--home</string>"), "{text}");
    assert!(
        text.contains(&format!("<string>{}</string>", t.a2a_home.display())),
        "{text}"
    );
    assert!(text.contains("<string>gc</string>"), "{text}");
    assert!(!text.contains("<string>--all</string>"), "{text}");
    assert!(
        text.contains(
            "<key>StartCalendarInterval</key>\n  <dict>\n    <key>Hour</key>\n    <integer>4</integer>\n    <key>Minute</key>\n    <integer>17</integer>\n  </dict>"
        ),
        "{text}"
    );
    assert!(text.contains("<key>RunAtLoad</key>\n  <true/>"), "{text}");
    assert!(!text.contains("KeepAlive"), "a schedule, not a daemon: {text}");
    let log = t.a2a_home.join("logs").join("gc.log");
    assert!(
        text.contains(&format!(
            "<key>StandardOutPath</key>\n  <string>{}</string>",
            log.display()
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "<key>StandardErrorPath</key>\n  <string>{}</string>",
            log.display()
        )),
        "{text}"
    );
    assert!(
        t.a2a_home.join("logs").is_dir(),
        "launchd will not create the log directory"
    );

    let out = schedule_cmd(&t.a2a_home, &t.work, &t.fake_home, &["uninstall-schedule"])
        .assert()
        .success();
    let v = json(&out);
    assert_eq!(v["command"], "gc uninstall-schedule");
    assert_eq!(v["data"]["uninstalled"], true);
    assert_eq!(v["data"]["reload_skipped"], true);
    assert!(!plist.exists());
}

#[cfg(target_os = "macos")]
#[test]
fn install_schedule_takes_daily_and_all() {
    let t = tree();
    let out = schedule_cmd(
        &t.a2a_home,
        &t.work,
        &t.fake_home,
        &["install-schedule", "--daily", "03:30", "--all"],
    )
    .assert()
    .success();
    let v = json(&out);
    assert_eq!(v["data"]["daily"], "03:30");
    assert_eq!(v["data"]["all"], true);
    let text =
        std::fs::read_to_string(t.fake_home.join("Library/LaunchAgents/dev.a2a.gc.plist")).unwrap();
    assert!(
        text.contains("<string>gc</string>\n    <string>--all</string>\n  </array>"),
        "{text}"
    );
    assert!(
        text.contains("<key>Hour</key>\n    <integer>3</integer>\n    <key>Minute</key>\n    <integer>30</integer>"),
        "{text}"
    );
}

/// The default home needs no `--home`: launchd's environment has no
/// `A2A_HOME`, and the default is exactly what `a2a gc` resolves without one.
#[cfg(target_os = "macos")]
#[test]
fn install_schedule_on_the_default_home_passes_no_home_flag() {
    let t = tree();
    let out = common::a2a(&t.a2a_home, &t.work)
        .env("HOME", &t.fake_home)
        .env_remove("A2A_HOME")
        .env("A2A_TEST_SKIP_SERVICE_RELOAD", "1")
        .args(["--json", "gc", "install-schedule"])
        .assert()
        .success();
    let v = json(&out);
    assert_eq!(v["data"]["installed"], true);
    let text =
        std::fs::read_to_string(t.fake_home.join("Library/LaunchAgents/dev.a2a.gc.plist")).unwrap();
    assert!(!text.contains("--home"), "{text}");
    assert!(
        text.contains(&format!(
            "<string>{}</string>",
            t.fake_home.join(".a2a/logs/gc.log").display()
        )),
        "{text}"
    );
}

/// A non-default home chosen through `A2A_HOME` (not `--home`) still has to
/// reach the scheduled run, which will not inherit the variable.
#[cfg(target_os = "macos")]
#[test]
fn install_schedule_passes_home_for_an_a2a_home_env_override() {
    let t = tree();
    common::a2a(&t.a2a_home, &t.work)
        .env("HOME", &t.fake_home)
        .env("A2A_TEST_SKIP_SERVICE_RELOAD", "1")
        .args(["--json", "gc", "install-schedule"])
        .assert()
        .success();
    let text =
        std::fs::read_to_string(t.fake_home.join("Library/LaunchAgents/dev.a2a.gc.plist")).unwrap();
    assert!(text.contains("<string>--home</string>"), "{text}");
    assert!(
        text.contains(&format!("<string>{}</string>", t.a2a_home.display())),
        "{text}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn install_schedule_reload_bootstraps_without_bootout_when_unloaded() {
    let t = tree();
    let bin = t.work.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let launchctl_log = t.work.join("launchctl.log");
    let launchctl = bin.join("launchctl");
    std::fs::write(&launchctl, fake_launchctl()).unwrap();
    std::fs::set_permissions(&launchctl, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let out = common::a2a(&t.a2a_home, &t.work)
        .env("HOME", &t.fake_home)
        .env("PATH", &path)
        .env("A2A_FAKE_LAUNCHCTL_LOG", &launchctl_log)
        .arg("--json")
        .arg("--home")
        .arg(&t.a2a_home)
        .args(["gc", "install-schedule"])
        .assert()
        .success();
    assert_eq!(json(&out)["data"]["reload_skipped"], false);
    let log = std::fs::read_to_string(&launchctl_log).unwrap();
    assert!(log.contains("print gui/"), "{log}");
    assert!(log.contains("/dev.a2a.gc"), "{log}");
    assert!(log.contains("bootstrap gui/"), "{log}");
    assert!(!log.contains("bootout gui/"), "{log}");

    std::fs::write(&launchctl_log, "").unwrap();
    common::a2a(&t.a2a_home, &t.work)
        .env("HOME", &t.fake_home)
        .env("PATH", &path)
        .env("A2A_FAKE_LAUNCHCTL_LOG", &launchctl_log)
        .env("A2A_FAKE_LAUNCHCTL_PRINT", "loaded")
        .arg("--json")
        .arg("--home")
        .arg(&t.a2a_home)
        .args(["gc", "uninstall-schedule"])
        .assert()
        .success();
    let log = std::fs::read_to_string(&launchctl_log).unwrap();
    assert!(log.contains("bootout gui/"), "{log}");
    assert!(log.contains("/dev.a2a.gc"), "{log}");
    assert!(!t.fake_home.join("Library/LaunchAgents/dev.a2a.gc.plist").exists());
}

#[cfg(target_os = "macos")]
fn fake_launchctl() -> &'static str {
    r#"#!/bin/sh
printf '%s\n' "$*" >> "$A2A_FAKE_LAUNCHCTL_LOG"
case "$1" in
  print)
    if [ "$A2A_FAKE_LAUNCHCTL_PRINT" = "loaded" ]; then
      exit 0
    fi
    exit 113
    ;;
  *)
    exit 0
    ;;
esac
"#
}

#[cfg(target_os = "linux")]
#[test]
fn install_schedule_writes_systemd_service_and_timer() {
    let t = tree();
    let out = schedule_cmd(
        &t.a2a_home,
        &t.work,
        &t.fake_home,
        &["install-schedule", "--daily", "03:30", "--all"],
    )
    .assert()
    .success();
    let v = json(&out);
    assert_eq!(v["data"]["installed"], true);
    assert_eq!(v["data"]["reload_skipped"], true);
    assert_eq!(
        v["data"]["status_command"],
        "systemctl --user list-timers a2a-gc.timer"
    );
    let dir = t.fake_home.join(".config/systemd/user");
    let timer = dir.join("a2a-gc.timer");
    assert_eq!(
        v["data"]["path"].as_str(),
        Some(timer.to_string_lossy().as_ref())
    );
    let unit = std::fs::read_to_string(dir.join("a2a-gc.service")).unwrap();
    assert!(unit.contains("Type=oneshot"), "{unit}");
    assert!(unit.contains(" gc --all"), "{unit}");
    assert!(unit.contains("--home"), "{unit}");
    let timer_text = std::fs::read_to_string(&timer).unwrap();
    assert!(timer_text.contains("OnCalendar=*-*-* 03:30:00"), "{timer_text}");
    assert!(timer_text.contains("WantedBy=timers.target"), "{timer_text}");

    schedule_cmd(&t.a2a_home, &t.work, &t.fake_home, &["uninstall-schedule"])
        .assert()
        .success();
    assert!(!timer.exists());
    assert!(!dir.join("a2a-gc.service").exists());
}

#[test]
fn uninstall_schedule_when_nothing_is_installed_succeeds() {
    let t = tree();
    let out = schedule_cmd(&t.a2a_home, &t.work, &t.fake_home, &["uninstall-schedule"])
        .assert()
        .success();
    assert_eq!(json(&out)["data"]["uninstalled"], true);
}

#[test]
fn install_schedule_rejects_a_bad_daily_time() {
    let t = tree();
    for bad in ["25:00", "04:60", "4", "noon", "04:17:00"] {
        schedule_cmd(
            &t.a2a_home,
            &t.work,
            &t.fake_home,
            &["install-schedule", "--daily", bad],
        )
        .assert()
        .code(2);
    }
    assert!(!t.fake_home.join("Library").exists());
    assert!(!t.fake_home.join(".config").exists());
}

/// Subcommands must not cost the flags `a2a gc` already had.
#[test]
fn plain_gc_flags_still_parse_next_to_the_schedule_subcommands() {
    let t = tree();
    let out = common::a2a(&t.a2a_home, &t.work)
        .args(["--json", "gc", "--all", "--dry-run", "--age", "1d"])
        .assert()
        .success();
    let v = json(&out);
    assert_eq!(v["command"], "gc");
    let out = common::a2a(&t.a2a_home, &t.work)
        .args(["--json", "gc"])
        .assert()
        .success();
    assert_eq!(json(&out)["command"], "gc");
    // A run flag on the parent does not leak into a schedule subcommand.
    common::a2a(&t.a2a_home, &t.work)
        .env("HOME", &t.fake_home)
        .env("A2A_TEST_SKIP_SERVICE_RELOAD", "1")
        .args(["gc", "--dry-run", "install-schedule"])
        .assert()
        .code(2);
    assert!(!t.fake_home.join("Library").exists());
}
