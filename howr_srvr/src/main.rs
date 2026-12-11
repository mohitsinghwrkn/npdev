mod admin;
mod cas;
mod db;
mod discovery;

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path as AxumPath, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use cas::WorkspaceManifest;
use db::Db;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, env, fs, sync::Arc, time::Duration};

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
    #[serde(default)]
    pc_hostname: Option<String>,
}

#[derive(Serialize)]
struct LoginResponse {
    token: String,
    manifest: WorkspaceManifest,
    recovery_notice: String,
    can_undo: bool,
}

#[derive(Serialize)]
struct SyncPlanResponse {
    missing_chunks: Vec<String>,
}

#[derive(Serialize)]
struct QuotaExceededResponse {
    used_mb: f64,
    quota_mb: i64,
    message: String,
}

#[derive(Deserialize)]
struct RecoveryCommitRequest {
    username: String,
    pc_hostname: String,
    recovered_at_label: String,
    manifest: WorkspaceManifest,
}

#[tokio::main]
async fn main() {
    let vault_root = cas::vault_root_dir();
    fs::create_dir_all(&vault_root).expect("Failed to create server_vault directory");
    cas::init_cas_store();
    cas::migrate_legacy_vaults();

    // Brick 17: Startup Mark-and-Sweep GC (preserves manifest.json + prev_manifest.json)
    let gc = cas::run_garbage_collection(Duration::from_secs(600));
    if gc.deleted_chunks > 0 {
        println!(
            "Startup CAS GC swept {} orphaned chunks ({:.2} MB reclaimed; {} live chunks kept)",
            gc.deleted_chunks,
            gc.reclaimed_bytes as f64 / (1024.0 * 1024.0),
            gc.live_chunks
        );
    }

    let db_path = vault_root.join("howr.db");
    let database = Arc::new(
        Db::init(db_path.to_str().expect("Invalid DB path"))
            .expect("Failed to initialize SQLite database"),
    );

    let port: u16 = 8000;
    let _mdns_guard = discovery::start_mdns_beacon(port);

    let app = Router::new()
        // CAS Delta Sync & 1-Level Undo API
        .route("/login", post(handle_login))
        .route("/sync/manifest", get(handle_get_manifest))
        .route("/sync/chunk/{hash}", get(handle_get_chunk))
        .route("/sync/plan", post(handle_sync_plan))
        .route("/sync/upload/{hash}", post(handle_upload_chunk))
        .route("/sync/commit", post(handle_sync_commit))
        .route("/sync/undo", post(handle_sync_undo))
        // Power-Cut Recovery
        .route("/recovery/plan", post(handle_recovery_plan))
        .route("/recovery/upload/{hash}", post(handle_recovery_upload_chunk))
        .route("/recovery/commit", post(handle_recovery_commit))
        // Embedded Admin Web Console
        .route("/admin", get(admin::admin_dashboard))
        .route("/admin/login", post(admin::admin_login))
        .route("/admin/logout", post(admin::admin_logout))
        .route("/admin/gc", post(admin::run_gc_action))
        .route("/admin/users/create", post(admin::create_user_action))
        .route("/admin/users/update", post(admin::update_user_action))
        .route("/admin/users/undo", post(admin::undo_user_action))
        .route("/admin/users/reset-folder", post(admin::reset_folder_action))
        .route("/admin/users/delete", post(admin::delete_user_action))
        .with_state(database)
        .layer(DefaultBodyLimit::max(100 * 1024 * 1024));

    let bind_addr = format!("0.0.0.0:{}", port);
    println!(
        "HoWR srvr listening on http://{} (Vault: {})",
        bind_addr,
        vault_root.display()
    );

    let listener = tokio::net::TcpListener::bind(&bind_addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

fn require_session(
    db: &Db,
    headers: &HeaderMap,
) -> Result<(i64, String, String, String), (StatusCode, &'static str)> {
    let token = headers
        .get("X-Session-Token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or((StatusCode::UNAUTHORIZED, "Missing X-Session-Token"))?;

    let (user_id, username, pc) = db
        .resolve_session(&token)
        .ok_or((StatusCode::UNAUTHORIZED, "Invalid or expired session token"))?;

    Ok((user_id, username, pc, token))
}

fn require_lab_recovery_key(headers: &HeaderMap) -> Result<(), (StatusCode, &'static str)> {
    let expected = env::var("HOWR_LAB_RECOVERY_KEY")
        .unwrap_or_else(|_| "howr-lab-recovery-default-key".to_string());
    let provided = headers
        .get("X-Lab-Recovery-Key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim())
        .unwrap_or("");

    if provided == expected {
        Ok(())
    } else {
        Err((StatusCode::UNAUTHORIZED, "Invalid X-Lab-Recovery-Key"))
    }
}

fn check_user_quota(
    db: &Db,
    user_id: i64,
    username: &str,
    pc_hostname: &str,
    manifest: &WorkspaceManifest,
    log_audit: bool,
) -> Result<(), (StatusCode, Json<QuotaExceededResponse>)> {
    let quota_mb = db.get_user_quota_mb(user_id);
    if quota_mb <= 0 {
        return Ok(());
    }
    let (_, total_bytes) = manifest.stats();
    let max_bytes = (quota_mb as u64) * 1024 * 1024;

    if total_bytes > max_bytes {
        let used_mb = total_bytes as f64 / (1024.0 * 1024.0);
        if log_audit {
            db.log_quota_exceeded(username, pc_hostname, used_mb, quota_mb);
        }
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(QuotaExceededResponse {
                used_mb,
                quota_mb,
                message: format!(
                    "Storage limit exceeded ({:.1} MB used of {} MB quota).",
                    used_mb, quota_mb
                ),
            }),
        ));
    }
    Ok(())
}

// 1. LOGIN
async fn handle_login(
    State(db): State<Arc<Db>>,
    Json(payload): Json<LoginRequest>,
) -> impl IntoResponse {
    let pc = payload
        .pc_hostname
        .unwrap_or_else(|| "lab-pc".to_string());

    let token = match db.authenticate_and_create_session(&payload.username, &payload.password, &pc) {
        Ok(tok) => tok,
        Err(msg) => {
            println!("Login rejected for '{}': {}", payload.username, msg);
            return (StatusCode::UNAUTHORIZED, msg).into_response();
        }
    };

    let manifest = cas::load_user_manifest(&payload.username);
    let recovery_notice = db.take_user_recovery_notice(&payload.username);
    let can_undo = cas::has_prev_manifest(&payload.username);

    println!(
        "Unlocked '{}' on {} ({} files, can_undo={})",
        payload.username,
        pc,
        manifest.files.len(),
        can_undo
    );

    (
        StatusCode::OK,
        [(
            header::HeaderName::from_static("x-session-token"),
            token.clone(),
        )],
        Json(LoginResponse {
            token,
            manifest,
            recovery_notice,
            can_undo,
        }),
    )
        .into_response()
}

// 2. GET MANIFEST
async fn handle_get_manifest(
    State(db): State<Arc<Db>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let (_, username, _, _) = match require_session(&db, &headers) {
        Ok(s) => s,
        Err(err) => return err.into_response(),
    };
    let manifest = cas::load_user_manifest(&username);
    (StatusCode::OK, Json(manifest)).into_response()
}

// 3. GET CHUNK
async fn handle_get_chunk(
    State(db): State<Arc<Db>>,
    headers: HeaderMap,
    AxumPath(hash): AxumPath<String>,
) -> impl IntoResponse {
    if let Err(err) = require_session(&db, &headers) {
        return err.into_response();
    }

    match cas::read_zst_chunk(&hash) {
        Ok(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/zstd")],
            bytes,
        )
            .into_response(),
        Err(msg) => (StatusCode::NOT_FOUND, msg).into_response(),
    }
}

// 4. SYNC PLAN
async fn handle_sync_plan(
    State(db): State<Arc<Db>>,
    headers: HeaderMap,
    Json(manifest): Json<WorkspaceManifest>,
) -> impl IntoResponse {
    let (user_id, username, pc_hostname, _) = match require_session(&db, &headers) {
        Ok(s) => s,
        Err(err) => return err.into_response(),
    };

    if let Err(quota_err) = check_user_quota(&db, user_id, &username, &pc_hostname, &manifest, true) {
        return quota_err.into_response();
    }

    (
        StatusCode::OK,
        Json(SyncPlanResponse {
            missing_chunks: compute_missing_chunks(&manifest),
        }),
    )
        .into_response()
}

// 5. UPLOAD CHUNK
async fn handle_upload_chunk(
    State(db): State<Arc<Db>>,
    headers: HeaderMap,
    AxumPath(hash): AxumPath<String>,
    body: Bytes,
) -> impl IntoResponse {
    if let Err(err) = require_session(&db, &headers) {
        return err.into_response();
    }

    match cas::verify_and_store_zst_chunk(&hash, &body) {
        Ok(()) => (StatusCode::OK, "Stored").into_response(),
        Err(msg) => (StatusCode::BAD_REQUEST, msg).into_response(),
    }
}

// 6. COMMIT MANIFEST & LOGOUT (Rotates manifest.json -> prev_manifest.json)
async fn handle_sync_commit(
    State(db): State<Arc<Db>>,
    headers: HeaderMap,
    Json(manifest): Json<WorkspaceManifest>,
) -> impl IntoResponse {
    let (user_id, username, pc_hostname, token) = match require_session(&db, &headers) {
        Ok(s) => s,
        Err(err) => return err.into_response(),
    };

    if let Err(quota_err) =
        check_user_quota(&db, user_id, &username, &pc_hostname, &manifest, false)
    {
        return quota_err.into_response();
    }

    for file in &manifest.files {
        for hash in &file.chunks {
            if !cas::chunk_exists(hash) {
                return (
                    StatusCode::BAD_REQUEST,
                    format!("Missing chunk {} in CAS store", hash),
                )
                    .into_response();
            }
        }
    }

    if let Err(msg) = cas::save_user_manifest(&username, &manifest) {
        return (StatusCode::INTERNAL_SERVER_ERROR, msg).into_response();
    }

    let (file_count, total_bytes) = manifest.stats();
    db.complete_logout(
        &token,
        user_id,
        &username,
        &pc_hostname,
        file_count as i64,
        total_bytes as i64,
    );

    println!(
        "CAS Delta Sync committed for '{}' ({} files, {} bytes)",
        username, file_count, total_bytes
    );
    (StatusCode::OK, "Delta sync committed").into_response()
}

// 7. BRICK 17: 1-LEVEL UNDO ROLLBACK (Restores prev_manifest.json and returns it)
async fn handle_sync_undo(
    State(db): State<Arc<Db>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let (_, username, pc_hostname, _) = match require_session(&db, &headers) {
        Ok(s) => s,
        Err(err) => return err.into_response(),
    };

    match cas::undo_user_manifest(&username) {
        Ok(restored) => {
            db.log_recovery_event(
                &username,
                &pc_hostname,
                &format!(
                    "Rolled back workspace to previous session ({} files)",
                    restored.files.len()
                ),
            );
            (StatusCode::OK, Json(restored)).into_response()
        }
        Err(msg) => (StatusCode::NOT_FOUND, msg).into_response(),
    }
}

// --- POWER-CUT RECOVERY ENDPOINTS ---

async fn handle_recovery_plan(
    headers: HeaderMap,
    Json(manifest): Json<WorkspaceManifest>,
) -> impl IntoResponse {
    if let Err(err) = require_lab_recovery_key(&headers) {
        return err.into_response();
    }

    (
        StatusCode::OK,
        Json(SyncPlanResponse {
            missing_chunks: compute_missing_chunks(&manifest),
        }),
    )
        .into_response()
}

async fn handle_recovery_upload_chunk(
    headers: HeaderMap,
    AxumPath(hash): AxumPath<String>,
    body: Bytes,
) -> impl IntoResponse {
    if let Err(err) = require_lab_recovery_key(&headers) {
        return err.into_response();
    }

    match cas::verify_and_store_zst_chunk(&hash, &body) {
        Ok(()) => (StatusCode::OK, "Stored").into_response(),
        Err(msg) => (StatusCode::BAD_REQUEST, msg).into_response(),
    }
}

async fn handle_recovery_commit(
    State(db): State<Arc<Db>>,
    headers: HeaderMap,
    Json(req): Json<RecoveryCommitRequest>,
) -> impl IntoResponse {
    if let Err(err) = require_lab_recovery_key(&headers) {
        return err.into_response();
    }

    let uname = req.username.trim();
    if uname.is_empty()
        || uname.contains('/')
        || uname.contains('\\')
        || uname.contains("..")
        || !db.user_exists(uname)
    {
        return (StatusCode::BAD_REQUEST, "Unknown or invalid recovery user").into_response();
    }

    for file in &req.manifest.files {
        for hash in &file.chunks {
            if !cas::chunk_exists(hash) {
                return (
                    StatusCode::BAD_REQUEST,
                    format!("Missing chunk {} in CAS store", hash),
                )
                    .into_response();
            }
        }
    }

    let safe_label: String = req
        .recovered_at_label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let folder_name = format!(
        "Recovery_{}",
        if safe_label.is_empty() {
            "PowerCut"
        } else {
            &safe_label
        }
    );

    let recovered_count =
        match cas::merge_recovery_into_manifest(uname, &folder_name, &req.manifest) {
            Ok(count) => count,
            Err(msg) => return (StatusCode::INTERNAL_SERVER_ERROR, msg).into_response(),
        };

    if recovered_count == 0 {
        db.log_recovery_event(
            uname,
            &req.pc_hostname,
            "Power-cut scan matched saved vault (0 unsaved changes; skipped Recovery folder)",
        );
        println!(
            "Power-cut scan for '{}': no unsaved changes compared to saved vault",
            uname
        );
        return (StatusCode::OK, "No unsaved changes").into_response();
    }

    db.set_user_recovery_notice(
        uname,
        &format!(
            "Recovered {} modified/new files from power failure -> Desktop\\{}",
            recovered_count, folder_name
        ),
    );
    db.log_recovery_event(
        uname,
        &req.pc_hostname,
        &format!(
            "Merged {} unsaved files into {}",
            recovered_count, folder_name
        ),
    );

    println!(
        "Power-cut recovery merged for '{}' into {} ({} unsaved files)",
        uname, folder_name, recovered_count
    );
    (StatusCode::OK, "Recovery merged into vault").into_response()
}

fn compute_missing_chunks(manifest: &WorkspaceManifest) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut missing = Vec::new();
    for file in &manifest.files {
        for hash in &file.chunks {
            if seen.insert(hash.clone()) && !cas::chunk_exists(hash) {
                missing.push(hash.clone());
            }
        }
    }
    missing
}