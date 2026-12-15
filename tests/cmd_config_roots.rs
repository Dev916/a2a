mod common;
use assert_cmd::Command;
use std::os::unix::fs::PermissionsExt;

fn run(home: &std::path::Path, args: &[&str]) -> assert_cmd::assert::Assert {
    let mut c = Command::cargo_bin("a2a").unwrap();
    c.env("A2A_HOME", home)
        .env("A2A_CODEX_BIN", common::stub_path())
        .env("A2A_BROKER_DISABLE", "1")
        .env_remove("A2A_ALLOWED_ROOTS")
        .args(args);
    c.assert()
}

#[test]
fn add_root_creates_config_and_reports_json_shape() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let root = tmp.path().join("Development");
    std::fs::create_dir_all(&root).unwrap();

    let out = run(
        &home,
        &["--json", "config", "add-root", root.to_str().unwrap()],
    )
    .success();
    let v: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    let canon = std::fs::canonicalize(&root).unwrap();
    assert_eq!(v["data"]["added"], true);
    assert_eq!(v["data"]["path"], canon.to_str().unwrap());
    assert_eq!(
        v["data"]["allowed_roots"].as_array().unwrap()[0],
        serde_json::json!(canon.to_str().unwrap())
    );
    assert!(
        std::fs::read_to_string(home.join("config.toml"))
            .unwrap()
            .contains("allowed_roots"),
        "config.toml is created with the allowed_roots key"
    );
}

#[test]
fn add_root_preserves_existing_comments_and_dedupes_contained_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let root = tmp.path().join("Development");
    let child = root.join("project");
    std::fs::create_dir_all(&child).unwrap();
    std::fs::write(
        home.join("config.toml"),
        "# keep this comment\nallowed_roots = []\n",
    )
    .unwrap();

    run(&home, &["config", "add-root", root.to_str().unwrap()]).success();
    let again = run(&home, &["config", "add-root", child.to_str().unwrap()]).success();
    let stdout = String::from_utf8(again.get_output().stdout.clone()).unwrap();
    assert!(
        stdout.contains("already covered"),
        "dedupe should be friendly: {stdout}"
    );
    let text = std::fs::read_to_string(home.join("config.toml")).unwrap();
    assert!(text.contains("# keep this comment"));
    assert_eq!(
        text.matches(std::fs::canonicalize(&root).unwrap().to_str().unwrap())
            .count(),
        1,
        "the root is present exactly once: {text}"
    );
}

#[test]
fn add_root_rejects_nonexistent_and_non_directory_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let missing = tmp.path().join("missing");
    let out = run(
        &home,
        &["--json", "config", "add-root", missing.to_str().unwrap()],
    )
    .code(9);
    let v: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["error"]["code"], "ROOT_NOT_FOUND");
    assert!(v["error"]["remedy"]
        .as_str()
        .unwrap()
        .contains("pass a directory that exists"));

    let file = tmp.path().join("file");
    std::fs::write(&file, "not a dir").unwrap();
    let out = run(
        &home,
        &["--json", "config", "add-root", file.to_str().unwrap()],
    )
    .code(9);
    let v: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["error"]["code"], "ROOT_NOT_FOUND");
    assert!(v["error"]["message"]
        .as_str()
        .unwrap()
        .contains("not a directory"));
}

#[test]
fn add_root_reports_config_not_writable() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let root = tmp.path().join("Development");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join("LAYOUT_VERSION"), "1\n").unwrap();
    std::fs::create_dir_all(home.join("workers")).unwrap();
    std::fs::create_dir_all(home.join("worktrees")).unwrap();
    let original = std::fs::metadata(&home).unwrap().permissions();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o500)).unwrap();

    let out = run(
        &home,
        &["--json", "config", "add-root", root.to_str().unwrap()],
    )
    .code(9);

    std::fs::set_permissions(&home, original).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["error"]["code"], "CONFIG_NOT_WRITABLE");
    assert!(v["error"]["message"]
        .as_str()
        .unwrap()
        .contains("config.toml"));
}

fn json(out: &assert_cmd::assert::Assert) -> serde_json::Value {
    serde_json::from_slice(&out.get_output().stdout).unwrap()
}

#[test]
fn remove_root_drops_the_entry_preserves_comments_and_reports_json_shape() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let keep = tmp.path().join("Keep");
    let gone = tmp.path().join("Gone");
    std::fs::create_dir_all(&keep).unwrap();
    std::fs::create_dir_all(&gone).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(
        home.join("config.toml"),
        "# keep this comment\nallowed_roots = []\n",
    )
    .unwrap();
    run(&home, &["config", "add-root", keep.to_str().unwrap()]).success();
    run(&home, &["config", "add-root", gone.to_str().unwrap()]).success();

    let out = run(
        &home,
        &["--json", "config", "remove-root", gone.to_str().unwrap()],
    )
    .success();
    let v = json(&out);
    let canon_gone = std::fs::canonicalize(&gone).unwrap();
    let canon_keep = std::fs::canonicalize(&keep).unwrap();
    assert_eq!(v["data"]["removed"], true);
    assert_eq!(v["data"]["path"], canon_gone.to_str().unwrap());
    assert_eq!(
        v["data"]["allowed_roots"],
        serde_json::json!([canon_keep.to_str().unwrap()])
    );
    let text = std::fs::read_to_string(home.join("config.toml")).unwrap();
    assert!(text.contains("# keep this comment"), "{text}");
    assert!(!text.contains(canon_gone.to_str().unwrap()), "{text}");
    assert!(text.contains(canon_keep.to_str().unwrap()), "{text}");
}

/// The main use: the directory was deleted, and the entry must still go —
/// spelled the way the user would type it (macOS tempdirs live under the
/// `/var` → `/private/var` symlink, and add-root wrote the canonical form).
#[test]
fn remove_root_works_when_the_directory_no_longer_exists() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let gone = tmp.path().join("deleted-worktree");
    std::fs::create_dir_all(&gone).unwrap();
    run(&home, &["config", "add-root", gone.to_str().unwrap()]).success();
    std::fs::remove_dir_all(&gone).unwrap();

    let out = run(&home, &["config", "remove-root", gone.to_str().unwrap()]).success();
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    assert!(stdout.starts_with("removed: "), "{stdout}");
    let stderr = String::from_utf8(out.get_output().stderr.clone()).unwrap();
    assert!(
        !stderr.contains("deleted-worktree"),
        "no per-command warning about the dead root: {stderr}"
    );
    let text = std::fs::read_to_string(home.join("config.toml")).unwrap();
    assert!(!text.contains("deleted-worktree"), "{text}");
}

#[test]
fn remove_root_of_an_unlisted_path_succeeds_and_says_so() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let never = tmp.path().join("never-added");

    let out = run(
        &home,
        &["--json", "config", "remove-root", never.to_str().unwrap()],
    )
    .success();
    let v = json(&out);
    assert_eq!(v["data"]["removed"], false);
    assert_eq!(v["data"]["allowed_roots"], serde_json::json!([]));
    assert!(
        !home.join("config.toml").exists(),
        "a no-op removal must not create config.toml"
    );

    let out = run(&home, &["config", "remove-root", never.to_str().unwrap()]).success();
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    assert!(stdout.starts_with("not listed: "), "{stdout}");
}

#[test]
fn prune_roots_drops_only_entries_whose_directory_is_gone() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let keep = tmp.path().join("Keep");
    let gone_a = tmp.path().join("gone-a");
    let gone_b = tmp.path().join("gone-b");
    for d in [&keep, &gone_a, &gone_b] {
        std::fs::create_dir_all(d).unwrap();
        run(&home, &["config", "add-root", d.to_str().unwrap()]).success();
    }
    let canon_keep = std::fs::canonicalize(&keep).unwrap();
    let canon_a = std::fs::canonicalize(&gone_a).unwrap();
    let canon_b = std::fs::canonicalize(&gone_b).unwrap();
    std::fs::remove_dir_all(&gone_a).unwrap();
    std::fs::remove_dir_all(&gone_b).unwrap();

    let out = run(&home, &["--json", "config", "prune-roots"]).success();
    let v = json(&out);
    assert_eq!(
        v["data"]["pruned"],
        serde_json::json!([canon_a.to_str().unwrap(), canon_b.to_str().unwrap()])
    );
    assert_eq!(
        v["data"]["allowed_roots"],
        serde_json::json!([canon_keep.to_str().unwrap()])
    );
    let text = std::fs::read_to_string(home.join("config.toml")).unwrap();
    assert!(!text.contains("gone-a") && !text.contains("gone-b"), "{text}");

    let out = run(&home, &["config", "prune-roots"]).success();
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    assert!(stdout.starts_with("nothing to prune"), "{stdout}");
}

#[test]
fn prune_roots_human_output_names_each_dropped_entry() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let gone = tmp.path().join("gone");
    std::fs::create_dir_all(&gone).unwrap();
    run(&home, &["config", "add-root", gone.to_str().unwrap()]).success();
    std::fs::remove_dir_all(&gone).unwrap();

    let out = run(&home, &["config", "prune-roots"]).success();
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    assert!(stdout.starts_with("pruned 1 missing root(s):"), "{stdout}");
    assert!(stdout.contains("gone"), "{stdout}");
    assert!(stdout.contains("config.toml"), "{stdout}");
}

/// A dead root is one doctor line, not a warning on every command.
#[test]
fn a_dead_root_prints_no_per_command_warning() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let gone = tmp.path().join("gone-root");
    std::fs::create_dir_all(&gone).unwrap();
    run(&home, &["config", "add-root", gone.to_str().unwrap()]).success();
    std::fs::remove_dir_all(&gone).unwrap();

    let out = run(&home, &["--json", "config", "show"]).success();
    let stderr = String::from_utf8(out.get_output().stderr.clone()).unwrap();
    assert!(!stderr.contains("gone-root"), "{stderr}");
    let out = run(&home, &["--json", "ls"]).success();
    let stderr = String::from_utf8(out.get_output().stderr.clone()).unwrap();
    assert!(!stderr.contains("gone-root"), "{stderr}");
}
