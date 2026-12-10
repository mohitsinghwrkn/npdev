use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const IGNORED_NAMES: &[&str] = &["desktop.ini", "thumbs.db", ".ds_store"];

/// Resolves the student working directory:
/// - If `HOWR_DEV_PATHS=1` is set, uses `../client_desktop` for isolated sandbox testing
/// - Otherwise (both `cargo run` and `--release`), uses `%USERPROFILE%\Desktop` directly
pub fn resolve_workspace_dir() -> PathBuf {
    if env::var("HOWR_DEV_PATHS").is_ok() {
        return PathBuf::from("../client_desktop");
    }
    if let Ok(profile) = env::var("USERPROFILE") {
        return Path::new(&profile).join("Desktop");
    }
    PathBuf::from(r"C:\Users\Public\Desktop")
}

pub fn should_ignore_entry(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    IGNORED_NAMES.contains(&lower.as_str()) || lower.starts_with("~$")
}

pub fn should_ignore_rel_path(rel_path: &Path) -> bool {
    rel_path
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .any(should_ignore_entry)
}

pub fn desktop_has_user_content(desktop: &Path) -> io::Result<bool> {
    if !desktop.exists() {
        return Ok(false);
    }
    for entry in fs::read_dir(desktop)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if !should_ignore_entry(&name) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn clean_user_desktop(desktop: &Path) -> io::Result<()> {
    if !desktop.exists() {
        fs::create_dir_all(desktop)?;
        return Ok(());
    }
    for entry in fs::read_dir(desktop)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if should_ignore_entry(&name) {
            continue;
        }
        let path = entry.path();
        if path.is_dir() {
            fs::remove_dir_all(&path)?;
        } else {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}