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
use std::{collections::HashSet, fs, sync::Arc};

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
}

#[derive(Serialize)]
struct SyncPlanResponse {
    missing_chunks: Vec<String>,
}

#[tokio::main]
async fn main() {
    fs::create_dir_all("../server_vault").expect("Failed to create server_vault");
    cas::init_cas_store();
    cas::migrate_legacy_vaults();

    let database = Arc::new(
        Db::init("../server_vault/howr.db").expect("Failed to initialize SQLite database"),
    );

    let port: u16 = 8000;
    let _mdns_guard = discovery::start_mdns_beacon(port);

    let app = Router::new()
        // CAS Delta Sync API
        .route("/login", post(handle_login))
        .route("/sync/manifest", get(handle_get_manifest))
        .route("/sync/chunk/{hash}", get(handle_get_chunk))
        .route("/sync/plan", post(handle_sync_plan))
        .route("/sync/upload/{hash}", post(handle_upload_chunk))
        .route("/sync/commit", post(handle_sync_commit))
        // Embedded Admin Web Console
        .route("/admin", get(admin::admin_dashboard))
        .route("/admin/login", post(admin::admin_login))
        .route("/admin/logout", post(admin::admin_logout))
        .route("/admin/users/create", post(admin::create_user_action))
        .route("/admin/users/update", post(admin::update_user_action))
        .route("/admin/users/reset-folder", post(admin::reset_folder_action))
        .route("/admin/users/delete", post(admin::delete_user_action))
        .with_state(database)
        .layer(DefaultBodyLimit::max(100 * 1024 * 1024));

    let bind_addr = format!("0.0.0.0:{}", port);
    println!("HoWR srvr (BLAKE3 CAS + zstd Delta) listening on http://{}", bind_addr);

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

// 1. LOGIN: Verify credentials, issue X-Session-Token + return current WorkspaceManifest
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
    println!(
        "Unlocked '{}' on {} ({} files in manifest)",
        payload.username,
        pc,
        manifest.files.len()
    );

    (
        StatusCode::OK,
        [(
            header::HeaderName::from_static("x-session-token"),
            token.clone(),
        )],
        Json(LoginResponse { token, manifest }),
    )
        .into_response()
}

// 2. GET MANIFEST: Used by client for non-destructive Re-download overlay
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

// 3. GET CHUNK: Streams compressed zstd chunk by BLAKE3 hash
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

// 4. SYNC PLAN: Client submits local manifest; server returns only missing BLAKE3 chunk hashes
async fn handle_sync_plan(
    State(db): State<Arc<Db>>,
    headers: HeaderMap,
    Json(manifest): Json<WorkspaceManifest>,
) -> impl IntoResponse {
    if let Err(err) = require_session(&db, &headers) {
        return err.into_response();
    }

    let mut seen = HashSet::new();
    let mut missing = Vec::new();
    for file in &manifest.files {
        for hash in &file.chunks {
            if seen.insert(hash.clone()) && !cas::chunk_exists(hash) {
                missing.push(hash.clone());
            }
        }
    }

    (
        StatusCode::OK,
        Json(SyncPlanResponse {
            missing_chunks: missing,
        }),
    )
        .into_response()
}

// 5. UPLOAD CHUNK: Client streams zstd-compressed block; server verifies BLAKE3 & deduplicates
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

// 6. COMMIT MANIFEST & LOGOUT: Saves updated manifest, records snapshot, closes session
async fn handle_sync_commit(
    State(db): State<Arc<Db>>,
    headers: HeaderMap,
    Json(manifest): Json<WorkspaceManifest>,
) -> impl IntoResponse {
    let (user_id, username, pc_hostname, token) = match require_session(&db, &headers) {
        Ok(s) => s,
        Err(err) => return err.into_response(),
    };

    // Ensure every referenced chunk is present in CAS before committing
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
