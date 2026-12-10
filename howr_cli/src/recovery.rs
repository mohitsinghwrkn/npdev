use crate::kiosk;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveSessionMarker {
    pub username: String,
    pub pc_name: String,
    pub started_at_unix: u64,
}

fn marker_path() -> PathBuf {
    kiosk::resolve_state_dir().join("active_session.json")
}

pub fn write_session_marker(username: &str) -> io::Result<()> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let marker = ActiveSessionMarker {
        username: username.to_string(),
        pc_name: std::env::var("COMPUTERNAME").unwrap_or_else(|_| "UNKNOWN-PC".into()),
        started_at_unix: now,
    };

    let path = marker_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(&marker)?)?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

pub fn read_unclean_session_marker() -> Option<ActiveSessionMarker> {
    let raw = fs::read(marker_path()).ok()?;
    serde_json::from_slice(&raw).ok()
}

pub fn clear_session_marker() -> io::Result<()> {
    let path = marker_path();
    if path.exists() {
        fs::remove_file(path)?;
    }
    Ok(())
}

/// Formats a filesystem-safe UTC timestamp label (e.g. "2026-12-08_14-23-05_UTC") without external crates
pub fn format_utc_timestamp_label() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Civil date from Unix days (Howard Hinnant algorithm)
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!(
        "{:04}-{:02}-{:02}_{:02}-{:02}-{:02}_UTC",
        year, m, d, hour, min, sec
    )
}