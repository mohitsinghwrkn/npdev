#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod kiosk;

use fastcdc::v2020::FastCDC;
use mdns_sd::{ServiceDaemon, ServiceEvent};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    env,
    fs::{self, File},
    io::{Cursor, Read, Write},
    net::IpAddr,
    path::Path,
    sync::{Arc, Mutex},
    thread,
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
}

#[derive(Deserialize)]
struct SyncPlanResponse {
    missing_chunks: Vec<String>,
}

#[derive(Default, Clone)]
struct SessionState {
    token: String,
}

fn main() -> Result<(), slint::PlatformError> {
    let ui = LoginWindow::new()?;
    ui.set_dev_mode(cfg!(debug_assertions));

    kiosk::set_kiosk_locked(true);
    kiosk::start_keyboard_lock_guard();
    ui.window()
        .on_close_requested(|| slint::CloseRequestResponse::KeepWindowShown);

    let session = Arc::new(Mutex::new(SessionState::default()));

    let initial_url =
        env::var("HOWR_SERVER_URL").unwrap_or_else(|_| "http://127.0.0.1:8000".to_string());
    let server_url = Arc::new(Mutex::new(initial_url.clone()));

    if env::var("HOWR_SERVER_URL").is_ok() {
        ui.set_server_found(true);
        ui.set_server_status(format!("Server: {}", initial_url).into());
    } else {
        let ui_mdns = ui.as_weak();
        let url_mdns = server_url.clone();
        thread::spawn(move || {
            discover_howr_server(ui_mdns, url_mdns);
        });
    }

    // --- HANDLER 1: UNLOCK (LOGIN -> CLEAN WORKSPACE FROM CAS MANIFEST) ---
    let ui_login = ui.as_weak();
    let sess_login = session.clone();
    let url_login = server_url.clone();
    ui.on_login_clicked(move |username, password| {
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
            ui.set_status_text("Unlocking workspace...".into());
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
                        Ok((file_count, token)) => {
                            kiosk::set_kiosk_locked(false);
                            *sess_store.lock().unwrap() = SessionState { token };
                            ui.set_active_user(user.into());
                            ui.set_confirm_mode("".into());
                            ui.set_logged_in(true);
                            ui.set_status_text(format!("Ready ({} files)", file_count).into());
                        }
                        Err(err_msg) => {
                            ui.set_status_text(err_msg.into());
                        }
                    }
                }
            });
        });
    });

    // --- HANDLER 2: SAVE & LOGOUT (FASTCDC + BLAKE3 + ZSTD DELTA SYNC) ---
    let ui_logout = ui.as_weak();
    let sess_logout = session.clone();
    let url_logout = server_url.clone();
    ui.on_logout_clicked(move || {
        let token = sess_logout.lock().unwrap().token.clone();
        let base_url = url_logout.lock().unwrap().clone();

        if let Some(ui) = ui_logout.upgrade() {
            ui.set_busy(true);
            ui.set_status_text("Syncing changed blocks...".into());
        }

        let thread_ui = ui_logout.clone();
        let sess_clear = sess_logout.clone();

        thread::spawn(move || {
            let result = delta_sync_and_clean(&base_url, &token);

            let _ = slint::invoke_from_event_loop(move || {
                if let Some(ui) = thread_ui.upgrade() {
                    ui.set_busy(false);
                    match result {
                        Ok(uploaded_chunks) => {
                            kiosk::clear_session_lock();
                            kiosk::set_kiosk_locked(true);
                            *sess_clear.lock().unwrap() = SessionState::default();
                            ui.set_active_user("".into());
                            ui.set_confirm_mode("".into());
                            ui.set_logged_in(false);
                            ui.set_status_text(
                                format!("Saved ({} new blocks synced)", uploaded_chunks).into(),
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

    // --- HANDLER 3: RE-DOWNLOAD FILES (NON-DESTRUCTIVE OVERLAY RESTORE) ---
    let ui_redownload = ui.as_weak();
    let sess_redownload = session.clone();
    let url_redownload = server_url.clone();
    ui.on_redownload_clicked(move || {
        let token = sess_redownload.lock().unwrap().token.clone();
        let base_url = url_redownload.lock().unwrap().clone();

        if let Some(ui) = ui_redownload.upgrade() {
            ui.set_busy(true);
            ui.set_status_text("Restoring server files (keeping new local files)...".into());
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

    // --- HANDLER 4: DISCARD & LOGOUT ---
    let ui_discard = ui.as_weak();
    let sess_discard = session.clone();
    ui.on_discard_clicked(move || {
        let local_wrkn = kiosk::resolve_wrkn_dir();
        if local_wrkn.exists() {
            if let Err(e) = fs::remove_dir_all(&local_wrkn) {
                if let Some(ui) = ui_discard.upgrade() {
                    ui.set_status_text(format!("Failed to clean local files: {}", e).into());
                }
                return;
            }
        }

        kiosk::clear_session_lock();
        kiosk::set_kiosk_locked(true);

        if let Some(ui) = ui_discard.upgrade() {
            *sess_discard.lock().unwrap() = SessionState::default();
            ui.set_active_user("".into());
            ui.set_confirm_mode("".into());
            ui.set_logged_in(false);
            ui.set_status_text("".into());
        }
    });

    // --- HANDLER 5: DEV ESCAPE HATCH ---
    ui.on_dev_exit_clicked(|| {
        if cfg!(debug_assertions) {
            std::process::exit(0);
        }
    });

    ui.run()
}

fn discover_howr_server(ui_weak: slint::Weak<LoginWindow>, server_url: Arc<Mutex<String>>) {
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

/// Login: authenticates, writes crash-recovery lock, clears stale local wrkn, materializes manifest
fn login_and_restore(
    base_url: &str,
    username: &str,
    password: &str,
) -> Result<(usize, String), String> {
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

    let target_dir = kiosk::resolve_wrkn_dir();
    kiosk::write_session_lock(&target_dir);

    if target_dir.exists() {
        let _ = fs::remove_dir_all(&target_dir);
    }
    fs::create_dir_all(&target_dir)
        .map_err(|e| format!("Failed to create wrkn folder: {}", e))?;

    materialize_manifest(
        &client,
        base_url,
        &login_data.token,
        &login_data.manifest,
        &target_dir,
    )?;

    Ok((login_data.manifest.files.len(), login_data.token))
}

/// Non-destructive overlay restore: overwrites/adds server files, keeps new local files untouched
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

    let target_dir = kiosk::resolve_wrkn_dir();
    fs::create_dir_all(&target_dir)
        .map_err(|e| format!("Failed to access wrkn folder: {}", e))?;

    materialize_manifest(&client, base_url, token, &manifest, &target_dir)?;
    Ok(manifest.files.len())
}

/// Downloads unique zstd chunks referenced by manifest and reconstructs files into target_dir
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
        fs::create_dir_all(target_dir.join(safe_rel))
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
            fs::create_dir_all(parent)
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

/// Scans local wrkn with FastCDC + BLAKE3, uploads ONLY missing zstd chunks, commits manifest
fn delta_sync_and_clean(base_url: &str, token: &str) -> Result<usize, String> {
    let local_wrkn = kiosk::resolve_wrkn_dir();
    if !local_wrkn.exists() {
        return Err("Local wrkn folder missing!".to_string());
    }

    let mut manifest = WorkspaceManifest::default();
    let mut chunk_bank: HashMap<String, Vec<u8>> = HashMap::new();

    for entry in WalkDir::new(&local_wrkn).into_iter().filter_map(|e| e.ok()) {
        let path = entry.path();
        let rel = match path.strip_prefix(&local_wrkn) {
            Ok(r) if !r.as_os_str().is_empty() => r.to_string_lossy().replace('\\', "/"),
            _ => continue,
        };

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

    let client = reqwest::blocking::Client::new();

    // Step 1: Ask server which BLAKE3 chunks it doesn't already have
    let plan_resp = client
        .post(format!("{}/sync/plan", base_url))
        .header("X-Session-Token", token)
        .json(&manifest)
        .send()
        .map_err(|_| "Sync failed: Server unreachable (files kept safe)".to_string())?;

    if !plan_resp.status().is_success() {
        return Err(format!("Sync plan rejected ({})", plan_resp.status()));
    }

    let plan: SyncPlanResponse = plan_resp
        .json()
        .map_err(|e| format!("Invalid sync plan: {}", e))?;

    // Step 2: Compress & upload ONLY the missing unique chunks
    let mut uploaded = 0usize;
    let unique_missing: HashSet<String> = plan.missing_chunks.into_iter().collect();
    for hash in unique_missing {
        if let Some(raw_bytes) = chunk_bank.get(&hash) {
            let zst_payload = zstd::stream::encode_all(Cursor::new(raw_bytes), 3)
                .map_err(|e| format!("Compression error: {}", e))?;

            let up_resp = client
                .post(format!("{}/sync/upload/{}", base_url, hash))
                .header("X-Session-Token", token)
                .body(zst_payload)
                .send()
                .map_err(|_| "Chunk upload failed (files kept safe)".to_string())?;

            if !up_resp.status().is_success() {
                return Err(format!("Server rejected chunk ({})", up_resp.status()));
            }
            uploaded += 1;
        }
    }

    // Step 3: Commit finalized manifest & close session
    let commit_resp = client
        .post(format!("{}/sync/commit", base_url))
        .header("X-Session-Token", token)
        .json(&manifest)
        .send()
        .map_err(|_| "Commit failed (files kept safe)".to_string())?;

    if !commit_resp.status().is_success() {
        return Err(format!("Commit rejected ({})", commit_resp.status()));
    }

    fs::remove_dir_all(&local_wrkn)
        .map_err(|e| format!("Synced, but failed to clean local folder: {}", e))?;

    Ok(uploaded)
}