#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod desktop_fs;
mod kiosk;
mod recovery;

use fastcdc::v2020::FastCDC;
use mdns_sd::{ServiceDaemon, ServiceEvent};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    env,
    fs::File,
    io::{Cursor, Read, Write},
    net::IpAddr,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};
use walkdir::WalkDir;

slint::include_modules!();

const SERVICE_TYPE: &str = "_howr._tcp.local.";

#[derive(Serialize)]
struct LoginRequest {
    username: String,
    password: String,
    pc_hostname: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Default)]
struct FileEntry {
    path: String,
    size: u64,
    chunks: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Default)]
struct WorkspaceManifest {
    dirs: Vec<String>,
    files: Vec<FileEntry>,
}

#[derive(Deserialize)]
struct LoginResponse {
    token: String,
    manifest: WorkspaceManifest,
    #[serde(default)]
    recovery_notice: String,
    #[serde(default)]
    can_undo: bool,
}

#[derive(Deserialize)]
struct SyncPlanResponse {
    missing_chunks: Vec<String>,
}

#[derive(Deserialize)]
struct QuotaExceededResponse {
    used_mb: f64,
    quota_mb: i64,
    message: String,
}

#[derive(Serialize)]
struct RecoveryCommitRequest {
    username: String,
    pc_hostname: String,
    recovered_at_label: String,
    manifest: WorkspaceManifest,
}

#[derive(Default, Clone)]
struct SessionState {
    token: String,
}

enum SyncOutcome {
    Success(usize),
    QuotaExceeded(String),
    Error(String),
}

fn lab_recovery_key() -> String {
    env::var("HOWR_LAB_RECOVERY_KEY")
        .unwrap_or_else(|_| "howr-lab-recovery-default-key".to_string())
}

fn apply_window_mode(
    ui: &LoginWindow,
    is_logged_in: bool,
    has_recovery_notice: bool,
    has_quota_warning: bool,
) {
    ui.set_logged_in(is_logged_in);
    if is_logged_in {
        ui.window().set_fullscreen(false);
        ui.window().set_maximized(false);
        let dock_w = if has_quota_warning { 380.0_f32 } else { 340.0_f32 };
        let dock_h = if has_quota_warning {
            280.0
        } else if has_recovery_notice {
            176.0
        } else {
            136.0
        };
        let scale = ui.window().scale_factor().max(1.0);
        ui.window()
            .set_size(slint::LogicalSize::new(dock_w, dock_h));

        let screen_w = primary_screen_width_px();
        let phys_w = (dock_w * scale) as i32;
        let x_pos = (screen_w - phys_w - 20).max(20);
        ui.window()
            .set_position(slint::PhysicalPosition::new(x_pos, 20));
    } else {
        ui.window()
            .set_position(slint::PhysicalPosition::new(0, 0));
        ui.window().set_maximized(true);
        ui.window().set_fullscreen(true);
    }
}

fn primary_screen_width_px() -> i32 {
    #[cfg(windows)]
    {
        #[link(name = "user32")]
        unsafe extern "system" {
            fn GetSystemMetrics(n_index: i32) -> i32;
        }
        let w = unsafe { GetSystemMetrics(0) };
        if w > 0 {
            return w;
        }
    }
    1920
}

fn main() -> Result<(), slint::PlatformError> {
    let ui = LoginWindow::new()?;
    ui.set_dev_mode(cfg!(debug_assertions));
    apply_window_mode(&ui, false, false, false);

    kiosk::set_kiosk_locked(true);
    kiosk::start_keyboard_lock_guard();
    ui.window()
        .on_close_requested(|| slint::CloseRequestResponse::KeepWindowShown);

    let session = Arc::new(Mutex::new(SessionState::default()));

    let env_url = env::var("HOWR_SERVER_URL").ok();
    let initial_url = env_url
        .clone()
        .unwrap_or_else(|| "http://127.0.0.1:8000".to_string());
    let server_url = Arc::new(Mutex::new(initial_url.clone()));
    let server_ready = Arc::new(AtomicBool::new(env_url.is_some()));

    if env_url.is_some() {
        ui.set_server_found(true);
        ui.set_server_status(format!("Server: {}", initial_url).into());
    } else {
        let ui_mdns = ui.as_weak();
        let url_mdns = server_url.clone();
        let ready_mdns = server_ready.clone();
        thread::spawn(move || {
            discover_howr_server(ui_mdns, url_mdns, ready_mdns);
        });
    }

    // --- BOOT-TIME POWER-CUT DETECTION & UPLOAD ---
    if let Some(marker) = recovery::read_unclean_session_marker() {
        ui.set_recovering(true);
        ui.set_recovery_status_text(
            format!(
                "Recovering system from last power failure (securing {}'s workspace)...",
                marker.username
            )
            .into(),
        );

        let ui_rec = ui.as_weak();
        let url_rec = server_url.clone();
        let ready_rec = server_ready.clone();

        thread::spawn(move || {
            run_boot_recovery_loop(marker, ui_rec, url_rec, ready_rec);
        });
    }

    // --- HANDLER 1: UNLOCK ---
    let ui_login = ui.as_weak();
    let sess_login = session.clone();
    let url_login = server_url.clone();
    ui.on_login_clicked(move |username, password| {
        if let Some(ui) = ui_login.upgrade() {
            if ui.get_recovering() {
                ui.set_status_text("Please wait: system recovery is still in progress.".into());
                return;
            }
        }

        let user = username.trim().to_string();
        let pass = password.to_string();

        if user.is_empty() || pass.is_empty() {
            if let Some(ui) = ui_login.upgrade() {
                ui.set_status_text("Enter both username and password.".into());
            }
            return;
        }

        if let Some(ui) = ui_login.upgrade() {
            ui.set_busy(true);
            ui.set_status_text("Unlocking Desktop workspace...".into());
        }

        let thread_ui = ui_login.clone();
        let sess_store = sess_login.clone();
        let base_url = url_login.lock().unwrap().clone();

        thread::spawn(move || {
            let result = login_and_restore(&base_url, &user, &pass);

            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = thread_ui.upgrade() {
                    ui.set_busy(false);
                    match result {
                        Ok((file_count, token, recovery_notice, can_undo)) => {
                            kiosk::set_kiosk_locked(false);
                            *sess_store.lock().unwrap() = SessionState { token };
                            let has_notice = !recovery_notice.is_empty();
                            ui.set_active_user(user.into());
                            ui.set_confirm_mode("".into());
                            ui.set_quota_warning("".into());
                            ui.set_can_undo(can_undo);
                            ui.set_recovery_notice(recovery_notice.into());
                            apply_window_mode(&ui, true, has_notice, false);
                            if !has_notice {
                                ui.set_status_text(
                                    format!("Desktop Ready ({} files)", file_count).into(),
                                );
                            } else {
                                ui.set_status_text("".into());
                            }
                        }
                        Err(err_msg) => {
                            ui.set_status_text(err_msg.into());
                        }
                    }
                }
            });
        });
    });

    // --- HANDLER 2: SAVE & LOGOUT ---
    let ui_logout = ui.as_weak();
    let sess_logout = session.clone();
    let url_logout = server_url.clone();
    ui.on_logout_clicked(move || {
        let token = sess_logout.lock().unwrap().token.clone();
        let base_url = url_logout.lock().unwrap().clone();

        if let Some(ui) = ui_logout.upgrade() {
            ui.set_busy(true);
            ui.set_quota_warning("".into());
            ui.set_status_text("Checking quota & syncing blocks...".into());
        }

        let thread_ui = ui_logout.clone();
        let sess_clear = sess_logout.clone();

        thread::spawn(move || {
            let outcome = delta_sync_and_clean(&base_url, &token);

            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = thread_ui.upgrade() {
                    ui.set_busy(false);
                    match outcome {
                        SyncOutcome::Success(uploaded_chunks) => {
                            let _ = recovery::clear_session_marker();
                            kiosk::set_kiosk_locked(true);
                            *sess_clear.lock().unwrap() = SessionState::default();
                            ui.set_active_user("".into());
                            ui.set_confirm_mode("".into());
                            ui.set_recovery_notice("".into());
                            ui.set_quota_warning("".into());
                            ui.set_can_undo(false);
                            apply_window_mode(&ui, false, false, false);
                            ui.set_status_text(
                                format!("Saved ({} new blocks synced)", uploaded_chunks).into(),
                            );
                        }
                        SyncOutcome::QuotaExceeded(detail_msg) => {
                            let has_rec = !ui.get_recovery_notice().is_empty();
                            ui.set_quota_warning(detail_msg.into());
                            ui.set_status_text("Quota Exceeded".into());
                            apply_window_mode(&ui, true, has_rec, true);
                        }
                        SyncOutcome::Error(err_msg) => {
                            ui.set_status_text(err_msg.into());
                        }
                    }
                }
            });
        });
    });

    // --- HANDLER 3: RE-DOWNLOAD FILES ---
    let ui_redownload = ui.as_weak();
    let sess_redownload = session.clone();
    let url_redownload = server_url.clone();
    ui.on_redownload_clicked(move || {
        let token = sess_redownload.lock().unwrap().token.clone();
        let base_url = url_redownload.lock().unwrap().clone();

        if let Some(ui) = ui_redownload.upgrade() {
            ui.set_busy(true);
            ui.set_status_text("Restoring server files to Desktop...".into());
        }

        let thread_ui = ui_redownload.clone();
        thread::spawn(move || {
            let result = overlay_restore_from_server(&base_url, &token);

            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = thread_ui.upgrade() {
                    ui.set_busy(false);
                    match result {
                        Ok(restored_count) => {
                            ui.set_status_text(
                                format!(
                                    "Restored {} server files (new files kept)",
                                    restored_count
                                )
                                .into(),
                            );
                        }
                        Err(err_msg) => {
                            ui.set_status_text(err_msg.into());
                        }
                    }
                }
            });
        });
    });

    // --- HANDLER 4: BRICK 17 1-LEVEL UNDO (ROLL BACK TO PREVIOUS SESSION) ---
    let ui_undo = ui.as_weak();
    let sess_undo = session.clone();
    let url_undo = server_url.clone();
    ui.on_undo_clicked(move || {
        let token = sess_undo.lock().unwrap().token.clone();
        let base_url = url_undo.lock().unwrap().clone();

        if let Some(ui) = ui_undo.upgrade() {
            ui.set_busy(true);
            ui.set_status_text("Rolling back to previous session...".into());
        }

        let thread_ui = ui_undo.clone();
        thread::spawn(move || {
            let result = undo_previous_session(&base_url, &token);

            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = thread_ui.upgrade() {
                    ui.set_busy(false);
                    match result {
                        Ok(restored_count) => {
                            ui.set_status_text(
                                format!("Rolled back ({} files restored)", restored_count).into(),
                            );
                        }
                        Err(err_msg) => {
                            ui.set_status_text(err_msg.into());
                        }
                    }
                }
            });
        });
    });

    // --- HANDLER 5: DISCARD & LOGOUT ---
    let ui_discard = ui.as_weak();
    let sess_discard = session.clone();
    ui.on_discard_clicked(move || {
        let desktop_dir = desktop_fs::resolve_workspace_dir();
        if let Err(e) = desktop_fs::clean_user_desktop(&desktop_dir) {
            if let Some(ui) = ui_discard.upgrade() {
                ui.set_status_text(format!("Failed to clean Desktop: {}", e).into());
            }
            return;
        }

        let _ = recovery::clear_session_marker();
        kiosk::set_kiosk_locked(true);

        if let Some(ui) = ui_discard.upgrade() {
            *sess_discard.lock().unwrap() = SessionState::default();
            ui.set_active_user("".into());
            ui.set_confirm_mode("".into());
            ui.set_recovery_notice("".into());
            ui.set_quota_warning("".into());
            ui.set_can_undo(false);
            apply_window_mode(&ui, false, false, false);
            ui.set_status_text("".into());
        }
    });

    // --- HANDLER 6: DISMISS QUOTA WARNING BANNER ---
    let ui_dismiss_q = ui.as_weak();
    ui.on_dismiss_quota_clicked(move || {
        if let Some(ui) = ui_dismiss_q.upgrade() {
            ui.set_quota_warning("".into());
            ui.set_status_text("Free up space & click Save & Logout".into());
            let has_rec = !ui.get_recovery_notice().is_empty();
            apply_window_mode(&ui, true, has_rec, false);
        }
    });

    // --- HANDLER 7: DEV ESCAPE HATCH ---
    ui.on_dev_exit_clicked(|| {
        if cfg!(debug_assertions) {
            std::process::exit(0);
        }
    });

    ui.run()
}

fn discover_howr_server(
    ui_weak: slint::Weak<LoginWindow>,
    server_url: Arc<Mutex<String>>,
    server_ready: Arc<AtomicBool>,
) {
    let mdns = match ServiceDaemon::new() {
        Ok(d) => d,
        Err(_) => return,
    };
    let receiver = match mdns.browse(SERVICE_TYPE) {
        Ok(r) => r,
        Err(_) => return,
    };

    while let Ok(event) = receiver.recv() {
        if let ServiceEvent::ServiceResolved(info) = event {
            let chosen_ip = info
                .get_addresses()
                .iter()
                .map(|scoped| scoped.to_ip_addr())
                .find(|ip| matches!(ip, IpAddr::V4(_)))
                .or_else(|| {
                    info.get_addresses()
                        .iter()
                        .map(|scoped| scoped.to_ip_addr())
                        .next()
                });

            if let Some(ip) = chosen_ip {
                let port = info.get_port();
                let discovered = format!("http://{}:{}", ip, port);
                *server_url.lock().unwrap() = discovered;
                server_ready.store(true, Ordering::SeqCst);

                let ui_copy = ui_weak.clone();
                let label = format!("Connected to HoWR Server ({}:{})", ip, port);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_copy.upgrade() {
                        ui.set_server_found(true);
                        ui.set_server_status(label.into());
                    }
                });
            }
        }
    }
}

fn run_boot_recovery_loop(
    marker: recovery::ActiveSessionMarker,
    ui_weak: slint::Weak<LoginWindow>,
    server_url: Arc<Mutex<String>>,
    server_ready: Arc<AtomicBool>,
) {
    let desktop_dir = desktop_fs::resolve_workspace_dir();

    loop {
        let has_content = desktop_fs::desktop_has_user_content(&desktop_dir).unwrap_or(false);
        if !has_content {
            let _ = desktop_fs::clean_user_desktop(&desktop_dir);
            let _ = recovery::clear_session_marker();
            break;
        }

        if !server_ready.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_secs(2));
            continue;
        }

        let base_url = server_url.lock().unwrap().clone();
        match upload_desktop_as_recovery(&base_url, &marker, &desktop_dir) {
            Ok(file_count) => {
                let _ = desktop_fs::clean_user_desktop(&desktop_dir);
                let _ = recovery::clear_session_marker();
                let ui_done = ui_weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_done.upgrade() {
                        ui.set_recovering(false);
                        ui.set_recovery_status_text("".into());
                        if file_count > 0 {
                            ui.set_status_text(
                                format!(
                                    "System recovered: {} unsaved files safely backed up.",
                                    file_count
                                )
                                .into(),
                            );
                        }
                    }
                });
                return;
            }
            Err(err_msg) => {
                let ui_retry = ui_weak.clone();
                let banner = format!(
                    "Recovering system from last power failure — waiting for server ({})...",
                    err_msg
                );
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_retry.upgrade() {
                        ui.set_recovery_status_text(banner.into());
                    }
                });
                thread::sleep(Duration::from_secs(3));
            }
        }
    }

    let ui_done = ui_weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(ui) = ui_done.upgrade() {
            ui.set_recovering(false);
            ui.set_recovery_status_text("".into());
        }
    });
}

fn scan_desktop_to_manifest(
    desktop_dir: &Path,
) -> Result<(WorkspaceManifest, HashMap<String, Vec<u8>>), String> {
    let mut manifest = WorkspaceManifest::default();
    let mut chunk_bank: HashMap<String, Vec<u8>> = HashMap::new();

    for entry in WalkDir::new(desktop_dir).into_iter().filter_map(|e| e.ok()) {
        let path = entry.path();
        let rel_path = match path.strip_prefix(desktop_dir) {
            Ok(r) if !r.as_os_str().is_empty() => r,
            _ => continue,
        };

        if desktop_fs::should_ignore_rel_path(rel_path) {
            continue;
        }

        let rel = rel_path.to_string_lossy().replace('\\', "/");

        if path.is_dir() {
            manifest.dirs.push(rel);
        } else if path.is_file() {
            let mut f = File::open(path).map_err(|e| format!("Open error: {}", e))?;
            let mut data = Vec::new();
            f.read_to_end(&mut data)
                .map_err(|e| format!("Read error: {}", e))?;
            let size = data.len() as u64;

            let mut file_chunks = Vec::new();
            if data.is_empty() {
                let hash = blake3::hash(&[]).to_hex().to_string();
                chunk_bank.entry(hash.clone()).or_default();
                file_chunks.push(hash);
            } else {
                let chunker = FastCDC::new(&data, 8192, 16384, 65536);
                for c in chunker {
                    let slice = &data[c.offset..c.offset + c.length];
                    let hash = blake3::hash(slice).to_hex().to_string();
                    chunk_bank
                        .entry(hash.clone())
                        .or_insert_with(|| slice.to_vec());
                    file_chunks.push(hash);
                }
            }

            manifest.files.push(FileEntry {
                path: rel,
                size,
                chunks: file_chunks,
            });
        }
    }

    Ok((manifest, chunk_bank))
}

fn upload_desktop_as_recovery(
    base_url: &str,
    marker: &recovery::ActiveSessionMarker,
    desktop_dir: &Path,
) -> Result<usize, String> {
    let (manifest, chunk_bank) = scan_desktop_to_manifest(desktop_dir)?;
    let file_count = manifest.files.len();
    if file_count == 0 && manifest.dirs.is_empty() {
        return Ok(0);
    }

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())?;
    let key = lab_recovery_key();

    let plan_resp = client
        .post(format!("{}/recovery/plan", base_url))
        .header("X-Lab-Recovery-Key", &key)
        .json(&manifest)
        .send()
        .map_err(|_| "server unreachable".to_string())?;

    if !plan_resp.status().is_success() {
        return Err(format!("HTTP {}", plan_resp.status()));
    }

    let plan: SyncPlanResponse = plan_resp
        .json()
        .map_err(|e| format!("invalid plan: {}", e))?;

    let unique_missing: HashSet<String> = plan.missing_chunks.into_iter().collect();
    for hash in unique_missing {
        if let Some(raw_bytes) = chunk_bank.get(&hash) {
            let zst_payload = zstd::stream::encode_all(Cursor::new(raw_bytes), 3)
                .map_err(|e| format!("zstd error: {}", e))?;

            let up_resp = client
                .post(format!("{}/recovery/upload/{}", base_url, hash))
                .header("X-Lab-Recovery-Key", &key)
                .body(zst_payload)
                .send()
                .map_err(|_| "upload interrupted".to_string())?;

            if !up_resp.status().is_success() {
                return Err(format!("chunk rejected ({})", up_resp.status()));
            }
        }
    }

    let commit_req = RecoveryCommitRequest {
        username: marker.username.clone(),
        pc_hostname: marker.pc_name.clone(),
        recovered_at_label: recovery::format_utc_timestamp_label(),
        manifest,
    };

    let commit_resp = client
        .post(format!("{}/recovery/commit", base_url))
        .header("X-Lab-Recovery-Key", &key)
        .json(&commit_req)
        .send()
        .map_err(|_| "commit unreachable".to_string())?;

    if !commit_resp.status().is_success() {
        return Err(format!("commit rejected ({})", commit_resp.status()));
    }

    Ok(file_count)
}

fn login_and_restore(
    base_url: &str,
    username: &str,
    password: &str,
) -> Result<(usize, String, String, bool), String> {
    let client = reqwest::blocking::Client::new();
    let hostname = env::var("COMPUTERNAME").ok();

    let payload = LoginRequest {
        username: username.to_string(),
        password: password.to_string(),
        pc_hostname: hostname,
    };

    let response = client
        .post(format!("{}/login", base_url))
        .json(&payload)
        .send()
        .map_err(|_| format!("Cannot reach HoWR srvr at {}", base_url))?;

    if response.status() == reqwest::StatusCode::UNAUTHORIZED {
        let msg = response
            .text()
            .unwrap_or_else(|_| "Invalid username or password.".to_string());
        return Err(msg);
    }
    if !response.status().is_success() {
        return Err(format!("Server error: {}", response.status()));
    }

    let login_data: LoginResponse = response
        .json()
        .map_err(|e| format!("Invalid server response: {}", e))?;

    let desktop_dir = desktop_fs::resolve_workspace_dir();
    recovery::write_session_marker(username)
        .map_err(|e| format!("Failed to write session marker: {}", e))?;

    desktop_fs::clean_user_desktop(&desktop_dir)
        .map_err(|e| format!("Failed to prepare Desktop: {}", e))?;

    materialize_manifest(
        &client,
        base_url,
        &login_data.token,
        &login_data.manifest,
        &desktop_dir,
    )?;

    Ok((
        login_data.manifest.files.len(),
        login_data.token,
        login_data.recovery_notice,
        login_data.can_undo,
    ))
}

fn overlay_restore_from_server(base_url: &str, token: &str) -> Result<usize, String> {
    let client = reqwest::blocking::Client::new();
    let response = client
        .get(format!("{}/sync/manifest", base_url))
        .header("X-Session-Token", token)
        .send()
        .map_err(|_| "Cannot reach server to restore files".to_string())?;

    if !response.status().is_success() {
        return Err(format!("Server rejected restore ({})", response.status()));
    }

    let manifest: WorkspaceManifest = response
        .json()
        .map_err(|e| format!("Invalid manifest: {}", e))?;

    let desktop_dir = desktop_fs::resolve_workspace_dir();
    std::fs::create_dir_all(&desktop_dir)
        .map_err(|e| format!("Failed to access Desktop: {}", e))?;

    materialize_manifest(&client, base_url, token, &manifest, &desktop_dir)?;
    Ok(manifest.files.len())
}

fn undo_previous_session(base_url: &str, token: &str) -> Result<usize, String> {
    let client = reqwest::blocking::Client::new();
    let response = client
        .post(format!("{}/sync/undo", base_url))
        .header("X-Session-Token", token)
        .send()
        .map_err(|_| "Cannot reach server to undo last sync".to_string())?;

    if !response.status().is_success() {
        let msg = response
            .text()
            .unwrap_or_else(|_| "Undo unavailable".to_string());
        return Err(msg);
    }

    let manifest: WorkspaceManifest = response
        .json()
        .map_err(|e| format!("Invalid undo manifest: {}", e))?;

    let desktop_dir = desktop_fs::resolve_workspace_dir();
    desktop_fs::clean_user_desktop(&desktop_dir)
        .map_err(|e| format!("Failed to clean Desktop for rollback: {}", e))?;

    materialize_manifest(&client, base_url, token, &manifest, &desktop_dir)?;
    Ok(manifest.files.len())
}

fn materialize_manifest(
    client: &reqwest::blocking::Client,
    base_url: &str,
    token: &str,
    manifest: &WorkspaceManifest,
    target_dir: &Path,
) -> Result<(), String> {
    for dir in &manifest.dirs {
        let safe_rel = Path::new(dir);
        if safe_rel.is_absolute() || dir.contains("..") {
            continue;
        }
        std::fs::create_dir_all(target_dir.join(safe_rel))
            .map_err(|e| format!("Failed creating dir '{}': {}", dir, e))?;
    }

    let mut chunk_cache: HashMap<String, Vec<u8>> = HashMap::new();

    for file in &manifest.files {
        let safe_rel = Path::new(&file.path);
        if safe_rel.is_absolute() || file.path.contains("..") {
            continue;
        }
        let out_path = target_dir.join(safe_rel);
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating parent dir: {}", e))?;
        }

        let mut out_file = File::create(&out_path)
            .map_err(|e| format!("Failed writing '{}': {}", file.path, e))?;

        for hash in &file.chunks {
            let raw_bytes = if let Some(cached) = chunk_cache.get(hash) {
                cached.clone()
            } else {
                let resp = client
                    .get(format!("{}/sync/chunk/{}", base_url, hash))
                    .header("X-Session-Token", token)
                    .send()
                    .map_err(|_| format!("Network error fetching block {}", &hash[..8]))?;

                if !resp.status().is_success() {
                    return Err(format!("Missing block {} on server", &hash[..8]));
                }

                let zst_bytes = resp
                    .bytes()
                    .map_err(|e| format!("Read chunk error: {}", e))?;
                let decoded = zstd::stream::decode_all(Cursor::new(zst_bytes))
                    .map_err(|e| format!("Decompress error: {}", e))?;
                chunk_cache.insert(hash.clone(), decoded.clone());
                decoded
            };

            out_file
                .write_all(&raw_bytes)
                .map_err(|e| format!("File write error: {}", e))?;
        }
    }

    Ok(())
}

fn delta_sync_and_clean(base_url: &str, token: &str) -> SyncOutcome {
    let desktop_dir = desktop_fs::resolve_workspace_dir();
    if !desktop_dir.exists() {
        return SyncOutcome::Error("Desktop folder missing!".to_string());
    }

    let (manifest, chunk_bank) = match scan_desktop_to_manifest(&desktop_dir) {
        Ok(res) => res,
        Err(e) => return SyncOutcome::Error(e),
    };
    let client = reqwest::blocking::Client::new();

    let plan_resp = match client
        .post(format!("{}/sync/plan", base_url))
        .header("X-Session-Token", token)
        .json(&manifest)
        .send()
    {
        Ok(r) => r,
        Err(_) => {
            return SyncOutcome::Error(
                "Sync failed: Server unreachable (files kept safe)".to_string(),
            )
        }
    };

    if plan_resp.status() == reqwest::StatusCode::PAYLOAD_TOO_LARGE {
        let detail = plan_resp
            .json::<QuotaExceededResponse>()
            .map(|q| {
                format!(
                    "Using {:.1} MB of your {} MB limit ({:.1} MB over).",
                    q.used_mb,
                    q.quota_mb,
                    (q.used_mb - q.quota_mb as f64).max(0.1)
                )
            })
            .unwrap_or_else(|_| "Your Desktop exceeds your assigned lab storage quota.".into());
        return SyncOutcome::QuotaExceeded(detail);
    }

    if !plan_resp.status().is_success() {
        return SyncOutcome::Error(format!("Sync plan rejected ({})", plan_resp.status()));
    }

    let plan: SyncPlanResponse = match plan_resp.json() {
        Ok(p) => p,
        Err(e) => return SyncOutcome::Error(format!("Invalid sync plan: {}", e)),
    };

    let mut uploaded = 0usize;
    let unique_missing: HashSet<String> = plan.missing_chunks.into_iter().collect();
    for hash in unique_missing {
        if let Some(raw_bytes) = chunk_bank.get(&hash) {
            let zst_payload = match zstd::stream::encode_all(Cursor::new(raw_bytes), 3) {
                Ok(p) => p,
                Err(e) => return SyncOutcome::Error(format!("Compression error: {}", e)),
            };

            let up_resp = match client
                .post(format!("{}/sync/upload/{}", base_url, hash))
                .header("X-Session-Token", token)
                .body(zst_payload)
                .send()
            {
                Ok(r) => r,
                Err(_) => {
                    return SyncOutcome::Error(
                        "Chunk upload failed (files kept safe)".to_string(),
                    )
                }
            };

            if !up_resp.status().is_success() {
                return SyncOutcome::Error(format!("Server rejected chunk ({})", up_resp.status()));
            }
            uploaded += 1;
        }
    }

    let commit_resp = match client
        .post(format!("{}/sync/commit", base_url))
        .header("X-Session-Token", token)
        .json(&manifest)
        .send()
    {
        Ok(r) => r,
        Err(_) => {
            return SyncOutcome::Error("Commit failed (files kept safe)".to_string());
        }
    };

    if commit_resp.status() == reqwest::StatusCode::PAYLOAD_TOO_LARGE {
        return SyncOutcome::QuotaExceeded(
            "Your Desktop exceeds your assigned lab storage quota.".into(),
        );
    }

    if !commit_resp.status().is_success() {
        return SyncOutcome::Error(format!("Commit rejected ({})", commit_resp.status()));
    }

    if let Err(e) = desktop_fs::clean_user_desktop(&desktop_dir) {
        return SyncOutcome::Error(format!("Synced, but failed to clean Desktop: {}", e));
    }

    SyncOutcome::Success(uploaded)
}