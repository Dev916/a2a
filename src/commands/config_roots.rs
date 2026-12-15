use crate::home::A2aHome;
use crate::output::{AppError, ExitCode};
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use toml_edit::{Array, DocumentMut, Item, Table};

pub(crate) struct AddRoot {
    pub added: bool,
    pub path: PathBuf,
    pub allowed_roots: Vec<PathBuf>,
}

pub fn run(home: &A2aHome, path: &Path, json_mode: bool, _quiet: bool) -> Result<Value, AppError> {
    let out = add_root(home, path)?;
    if json_mode {
        Ok(json!({
            "added": out.added,
            "path": out.path,
            "allowed_roots": out.allowed_roots,
        }))
    } else {
        let verb = if out.added {
            "added"
        } else {
            "already covered"
        };
        Ok(Value::String(format!(
            "{verb}: {}\nconfig: {}",
            out.path.display(),
            config_path(home).display()
        )))
    }
}

pub(crate) fn add_root(home: &A2aHome, path: &Path) -> Result<AddRoot, AppError> {
    let canon = canonical_root(path)?;
    ensure_config_writable(home)?;
    let cfg_path = config_path(home);
    let mut doc = read_config_doc(&cfg_path)?;
    let existing = configured_roots(&doc)?;

    let already_covered = existing.iter().any(|root| canon.starts_with(root));
    if already_covered {
        return Ok(AddRoot {
            added: false,
            path: canon,
            allowed_roots: existing,
        });
    }

    if !doc.as_table().contains_key("allowed_roots") {
        doc["allowed_roots"] = toml_edit::value(Array::default());
    }
    let arr = doc["allowed_roots"].as_array_mut().ok_or_else(|| {
        AppError::new(
            "CONFIG_INVALID",
            ExitCode::Precondition,
            "allowed_roots must be an array of strings",
        )
        .remedy("fix allowed_roots in $A2A_HOME/config.toml")
    })?;
    let path_text = canon.to_string_lossy().to_string();
    arr.push(path_text);
    write_config_doc(&cfg_path, &doc)?;

    let mut allowed_roots = existing;
    allowed_roots.push(canon.clone());
    Ok(AddRoot {
        added: true,
        path: canon,
        allowed_roots,
    })
}

pub(crate) struct RemoveRoot {
    pub removed: bool,
    pub path: PathBuf,
    /// The entries left in config.toml, as written — dead ones included.
    pub allowed_roots: Vec<PathBuf>,
}

/// `a2a config remove-root <dir>` — idempotent; the directory need not exist
/// (a deleted worktree root is the main reason to run it).
pub fn run_remove(
    home: &A2aHome,
    path: &Path,
    json_mode: bool,
    _quiet: bool,
) -> Result<Value, AppError> {
    let out = remove_root(home, path)?;
    if json_mode {
        Ok(json!({
            "removed": out.removed,
            "path": out.path,
            "allowed_roots": out.allowed_roots,
        }))
    } else {
        let verb = if out.removed { "removed" } else { "not listed" };
        Ok(Value::String(format!(
            "{verb}: {}\nconfig: {}",
            out.path.display(),
            config_path(home).display()
        )))
    }
}

pub(crate) fn remove_root(home: &A2aHome, path: &Path) -> Result<RemoveRoot, AppError> {
    let wanted = match_key(path);
    let cfg_path = config_path(home);
    let mut doc = read_config_doc(&cfg_path)?;
    let entries = configured_entries(&doc)?;
    let keep: Vec<bool> = entries.iter().map(|e| match_key(e) != wanted).collect();
    let removed = keep.iter().any(|k| !k);
    if removed {
        ensure_config_writable(home)?;
        retain_entries(&mut doc, &keep)?;
        write_config_doc(&cfg_path, &doc)?;
    }
    Ok(RemoveRoot {
        removed,
        path: wanted,
        allowed_roots: kept(entries, &keep),
    })
}

pub(crate) struct PruneRoots {
    pub pruned: Vec<PathBuf>,
    pub allowed_roots: Vec<PathBuf>,
}

/// `a2a config prune-roots` — drop every allowed_roots entry whose directory
/// is gone. "Gone" is exactly what `config::load` drops: the entry does not
/// canonicalize.
pub fn run_prune(home: &A2aHome, json_mode: bool, _quiet: bool) -> Result<Value, AppError> {
    let out = prune_roots(home)?;
    if json_mode {
        Ok(json!({
            "pruned": out.pruned,
            "allowed_roots": out.allowed_roots,
        }))
    } else if out.pruned.is_empty() {
        Ok(Value::String(format!(
            "nothing to prune: every allowed_roots entry exists\nconfig: {}",
            config_path(home).display()
        )))
    } else {
        Ok(Value::String(format!(
            "pruned {} missing root(s): {}\nconfig: {}",
            out.pruned.len(),
            out.pruned
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", "),
            config_path(home).display()
        )))
    }
}

pub(crate) fn prune_roots(home: &A2aHome) -> Result<PruneRoots, AppError> {
    let cfg_path = config_path(home);
    let mut doc = read_config_doc(&cfg_path)?;
    let entries = configured_entries(&doc)?;
    let keep: Vec<bool> = entries
        .iter()
        .map(|e| std::fs::canonicalize(e).is_ok())
        .collect();
    let pruned: Vec<PathBuf> = entries
        .iter()
        .zip(&keep)
        .filter(|(_, k)| !**k)
        .map(|(e, _)| e.clone())
        .collect();
    if !pruned.is_empty() {
        ensure_config_writable(home)?;
        retain_entries(&mut doc, &keep)?;
        write_config_doc(&cfg_path, &doc)?;
    }
    Ok(PruneRoots {
        pruned,
        allowed_roots: kept(entries, &keep),
    })
}

/// The spelling two paths are compared in. add-root writes the canonical
/// form, but a root being removed has usually been deleted and no longer
/// canonicalizes — so resolve the longest existing ancestor (that is where
/// symlinks such as macOS `/var` → `/private/var` live) and re-attach the
/// rest. Relative input is taken against the current directory, as add-root
/// takes it.
fn match_key(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let mut lexical = PathBuf::new();
    for c in abs.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                lexical.pop();
            }
            other => lexical.push(other.as_os_str()),
        }
    }
    let mut ancestor = lexical.as_path();
    let mut rest: Vec<&std::ffi::OsStr> = Vec::new();
    loop {
        if let Ok(c) = std::fs::canonicalize(ancestor) {
            let mut out = c;
            for part in rest.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match (ancestor.parent(), ancestor.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name);
                ancestor = parent;
            }
            _ => return lexical,
        }
    }
}

fn kept(entries: Vec<PathBuf>, keep: &[bool]) -> Vec<PathBuf> {
    entries
        .into_iter()
        .zip(keep)
        .filter(|(_, k)| **k)
        .map(|(e, _)| e)
        .collect()
}

/// Every allowed_roots entry, as written — unlike [`configured_roots`], which
/// keeps only those that canonicalize.
fn configured_entries(doc: &DocumentMut) -> Result<Vec<PathBuf>, AppError> {
    let Some(arr) = roots_array(doc)? else {
        return Ok(vec![]);
    };
    let mut out = Vec::new();
    for v in arr {
        let Some(s) = v.as_str() else {
            return Err(roots_not_strings());
        };
        out.push(PathBuf::from(s));
    }
    Ok(out)
}

/// Drop the entries whose `keep` flag is false, in place, so every comment and
/// the formatting of the survivors is left as the user wrote it.
fn retain_entries(doc: &mut DocumentMut, keep: &[bool]) -> Result<(), AppError> {
    let arr = doc["allowed_roots"]
        .as_array_mut()
        .ok_or_else(roots_not_strings)?;
    let mut i = 0;
    arr.retain(|_| {
        let k = keep[i];
        i += 1;
        k
    });
    Ok(())
}

fn roots_array(doc: &DocumentMut) -> Result<Option<&Array>, AppError> {
    let Some(item) = doc.get("allowed_roots") else {
        return Ok(None);
    };
    item.as_array().map(Some).ok_or_else(roots_not_strings)
}

fn roots_not_strings() -> AppError {
    AppError::new(
        "CONFIG_INVALID",
        ExitCode::Precondition,
        "allowed_roots must be an array of strings",
    )
    .remedy("fix allowed_roots in $A2A_HOME/config.toml")
}

pub(crate) fn set_mesh_gateway_bool(
    home: &A2aHome,
    field: &str,
    value: bool,
) -> Result<(), AppError> {
    if field != "require_signed_rows" {
        return Err(AppError::new(
            "CONFIG_INVALID",
            ExitCode::Precondition,
            format!("mesh.gateway.{field} is not a supported boolean config key"),
        ));
    }
    ensure_config_writable(home)?;
    let path = config_path(home);
    let mut doc = read_config_doc(&path)?;
    let mesh = doc
        .as_table_mut()
        .entry("mesh")
        .or_insert_with(|| Item::Table(Table::new()));
    let mesh = mesh.as_table_mut().ok_or_else(|| {
        AppError::new(
            "CONFIG_INVALID",
            ExitCode::Precondition,
            "mesh must be a table before mesh.gateway can be set",
        )
        .remedy("fix mesh in $A2A_HOME/config.toml")
    })?;
    let gateway = mesh
        .entry("gateway")
        .or_insert_with(|| Item::Table(Table::new()));
    let gateway = gateway.as_table_mut().ok_or_else(|| {
        AppError::new(
            "CONFIG_INVALID",
            ExitCode::Precondition,
            "mesh.gateway must be a table",
        )
        .remedy("fix mesh.gateway in $A2A_HOME/config.toml")
    })?;
    if gateway.contains_key(field) {
        return Ok(());
    }
    gateway.insert(field, toml_edit::value(value));
    write_config_doc(&path, &doc)
}

pub(crate) fn config_path(home: &A2aHome) -> PathBuf {
    home.root().join("config.toml")
}

pub(crate) fn canonical_root(path: &Path) -> Result<PathBuf, AppError> {
    let canon = std::fs::canonicalize(path).map_err(|e| {
        AppError::new(
            "ROOT_NOT_FOUND",
            ExitCode::Precondition,
            format!("root {}: {e}", path.display()),
        )
        .remedy("pass a directory that exists on this machine")
    })?;
    let meta = std::fs::metadata(&canon).map_err(|e| {
        AppError::new(
            "ROOT_NOT_FOUND",
            ExitCode::Precondition,
            format!("root {}: {e}", canon.display()),
        )
        .remedy("pass a directory that exists on this machine")
    })?;
    if !meta.is_dir() {
        return Err(AppError::new(
            "ROOT_NOT_FOUND",
            ExitCode::Precondition,
            format!("root {} is not a directory", canon.display()),
        )
        .remedy("pass a directory that exists on this machine"));
    }
    Ok(canon)
}

pub(crate) fn ensure_config_writable(home: &A2aHome) -> Result<(), AppError> {
    let path = config_path(home);
    if path.exists() {
        OpenOptions::new()
            .append(true)
            .open(&path)
            .map(|_| ())
            .map_err(|e| config_not_writable(&path, e))
    } else {
        let probe = home
            .root()
            .join(format!(".a2a-config-write-probe-{}", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&probe)
        {
            Ok(_) => {
                let _ = std::fs::remove_file(&probe);
                Ok(())
            }
            Err(e) => Err(config_not_writable(&path, e)),
        }
    }
}

fn read_config_doc(path: &Path) -> Result<DocumentMut, AppError> {
    if !path.exists() {
        return Ok(DocumentMut::new());
    }
    let text = std::fs::read_to_string(path).map_err(|e| {
        AppError::new(
            "CONFIG_READ",
            ExitCode::Precondition,
            format!("{}: {e}", path.display()),
        )
    })?;
    text.parse::<DocumentMut>().map_err(|e| {
        AppError::new(
            "CONFIG_PARSE",
            ExitCode::Precondition,
            format!("{}: {e}", path.display()),
        )
    })
}

fn write_config_doc(path: &Path, doc: &DocumentMut) -> Result<(), AppError> {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o644)
        .open(path)
        .map_err(|e| config_not_writable(path, e))?;
    file.write_all(doc.to_string().as_bytes())
        .map_err(|e| config_not_writable(path, e))
}

fn configured_roots(doc: &DocumentMut) -> Result<Vec<PathBuf>, AppError> {
    let Some(item) = doc.get("allowed_roots") else {
        return Ok(vec![]);
    };
    let arr = item.as_array().ok_or_else(|| {
        AppError::new(
            "CONFIG_INVALID",
            ExitCode::Precondition,
            "allowed_roots must be an array of strings",
        )
        .remedy("fix allowed_roots in $A2A_HOME/config.toml")
    })?;
    let mut roots = Vec::new();
    for v in arr {
        let Some(s) = v.as_str() else {
            return Err(AppError::new(
                "CONFIG_INVALID",
                ExitCode::Precondition,
                "allowed_roots must be an array of strings",
            )
            .remedy("fix allowed_roots in $A2A_HOME/config.toml"));
        };
        if let Ok(c) = std::fs::canonicalize(s) {
            if !roots.contains(&c) {
                roots.push(c);
            }
        }
    }
    Ok(roots)
}

fn config_not_writable(path: &Path, e: std::io::Error) -> AppError {
    AppError::new(
        "CONFIG_NOT_WRITABLE",
        ExitCode::Precondition,
        format!("{}: {e}", path.display()),
    )
}
