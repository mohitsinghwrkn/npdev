use crate::{
    cas::{self, WorkspaceManifest},
    db::Db,
};
use axum::{
    extract::{Form, Query, State},
    http::{header, HeaderMap},
    response::{Html, IntoResponse, Redirect},
};
use serde::Deserialize;
use std::{fs, sync::Arc, time::Duration};

#[derive(Deserialize)]
pub struct AdminQuery {
    #[serde(default)]
    pub msg: Option<String>,
    #[serde(default)]
    pub err: Option<String>,
}

#[derive(Deserialize)]
pub struct AdminLoginForm {
    pub username: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct CreateUserForm {
    pub username: String,
    pub full_name: String,
    pub role: String,
    pub password: String,
    pub quota_mb: i64,
}

#[derive(Deserialize)]
pub struct UpdateUserForm {
    pub user_id: i64,
    pub full_name: String,
    pub quota_mb: i64,
    #[serde(default)]
    pub is_active: Option<String>,
    #[serde(default)]
    pub new_password: String,
}

#[derive(Deserialize)]
pub struct UserActionForm {
    pub user_id: i64,
    pub username: String,
}

fn extract_admin_cookie(headers: &HeaderMap) -> Option<String> {
    let cookie_header = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix("howr_admin_token=") {
            return Some(val.to_string());
        }
    }
    None
}

fn is_authenticated(db: &Db, headers: &HeaderMap) -> bool {
    match extract_admin_cookie(headers) {
        Some(token) => db.verify_admin_token(&token),
        None => false,
    }
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn inspect_user_manifest(username: &str) -> (usize, String) {
    let manifest = cas::load_user_manifest(username);
    let (files, bytes) = manifest.stats();
    let mb = bytes as f64 / (1024.0 * 1024.0);
    (files, format!("{:.2} MB", mb))
}

// GET /admin
pub async fn admin_dashboard(
    State(db): State<Arc<Db>>,
    headers: HeaderMap,
    Query(q): Query<AdminQuery>,
) -> impl IntoResponse {
    if !is_authenticated(&db, &headers) {
        return Html(render_login_page(q.err.as_deref())).into_response();
    }

    let users = db.list_users();
    let sessions = db.list_active_sessions();
    let audits = db.list_recent_audits();
    let (cas_chunks, cas_disk_mb) = cas::cas_pool_stats();

    let mut user_rows_html = String::new();
    for u in &users {
        let (file_count, size_str) = inspect_user_manifest(&u.username);
        let checked = if u.is_active { "checked" } else { "" };
        let role_badge = if u.role == "admin" {
            r#"<span class="badge badge-admin">ADMIN</span>"#
        } else {
            r#"<span class="badge badge-student">STUDENT</span>"#
        };
        let undo_btn = if cas::has_prev_manifest(&u.username) {
            format!(
                r#"<form method="post" action="/admin/users/undo" style="display:inline;" onsubmit="return confirm('Restore {}\'s previous session backup?');">
                    <input type="hidden" name="user_id" value="{}">
                    <input type="hidden" name="username" value="{}">
                    <button type="submit" class="btn btn-secondary" title="Swap active manifest with prev_manifest.json">Undo Sync</button>
                </form>"#,
                escape_html(&u.username),
                u.id,
                escape_html(&u.username)
            )
        } else {
            String::new()
        };

        let delete_btn = if u.username == "admin" {
            r#"<span class="muted">Protected</span>"#.to_string()
        } else {
            format!(
                r#"<form method="post" action="/admin/users/delete" style="display:inline;" onsubmit="return confirm('Delete {} and wipe their workspace permanently?');">
                    <input type="hidden" name="user_id" value="{}">
                    <input type="hidden" name="username" value="{}">
                    <button type="submit" class="btn btn-danger">Delete</button>
                </form>"#,
                escape_html(&u.username),
                u.id,
                escape_html(&u.username)
            )
        };

        user_rows_html.push_str(&format!(
            r#"<tr>
                <td><strong>{}</strong><br>{}</td>
                <td>
                    <form method="post" action="/admin/users/update" class="inline-form">
                        <input type="hidden" name="user_id" value="{}">
                        <input type="text" name="full_name" value="{}" class="inp inp-sm" required>
                        <input type="number" name="quota_mb" value="{}" class="inp inp-xs" min="10" max="50000" title="Quota (MB)">
                        <input type="password" name="new_password" placeholder="New password (optional)" class="inp inp-sm">
                        <label class="chk"><input type="checkbox" name="is_active" value="1" {}> Active</label>
                        <button type="submit" class="btn btn-primary">Save</button>
                    </form>
                </td>
                <td>{} files<br><span class="muted">{} / {} MB</span></td>
                <td>
                    {}
                    <form method="post" action="/admin/users/reset-folder" style="display:inline;" onsubmit="return confirm('Reset {}\'s workspace to empty?');">
                        <input type="hidden" name="user_id" value="{}">
                        <input type="hidden" name="username" value="{}">
                        <button type="submit" class="btn btn-secondary">Reset Workspace</button>
                    </form>
                    {}
                </td>
            </tr>"#,
            escape_html(&u.username),
            role_badge,
            u.id,
            escape_html(&u.full_name),
            u.quota_mb,
            checked,
            file_count,
            size_str,
            u.quota_mb,
            undo_btn,
            escape_html(&u.username),
            u.id,
            escape_html(&u.username),
            delete_btn
        ));
    }

    let mut session_rows_html = String::new();
    if sessions.is_empty() {
        session_rows_html.push_str(
            r#"<tr><td colspan="3" class="muted">No student PCs currently unlocked.</td></tr>"#,
        );
    } else {
        for s in sessions {
            session_rows_html.push_str(&format!(
                r#"<tr><td><span class="dot"></span> {}</td><td>{}</td><td>{} UTC</td></tr>"#,
                escape_html(&s.username),
                escape_html(&s.pc_hostname),
                escape_html(&s.logged_in_at)
            ));
        }
    }

    let mut audit_rows_html = String::new();
    for a in audits {
        audit_rows_html.push_str(&format!(
            r#"<tr><td>{}</td><td><span class="badge badge-student">{}</span></td><td>{}</td><td>{}</td><td class="muted">{}</td></tr>"#,
            escape_html(&a.actor),
            escape_html(&a.event_type),
            escape_html(&a.pc_hostname),
            escape_html(&a.details),
            escape_html(&a.created_at)
        ));
    }

    let banner = if let Some(m) = q.msg {
        format!(r#"<div class="alert alert-ok">{}</div>"#, escape_html(&m))
    } else if let Some(e) = q.err {
        format!(r#"<div class="alert alert-err">{}</div>"#, escape_html(&e))
    } else {
        String::new()
    };

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>HoWR Admin Console — The Northern Power Labs</title>
<style>{}</style>
</head>
<body>
<div class="container">
    <header class="topbar">
        <div>
            <span class="pill">HoWR</span>
            <h1>Lab Admin Console</h1>
            <p class="muted">The Northern Power Labs • BLAKE3 CAS Pool: {} unique chunks ({} on disk)</p>
        </div>
        <div class="inline-form">
            <form method="post" action="/admin/gc">
                <button type="submit" class="btn btn-secondary" title="Sweep orphaned chunks not in manifest.json or prev_manifest.json">Run CAS GC</button>
            </form>
            <form method="post" action="/admin/logout">
                <button type="submit" class="btn btn-secondary">Sign Out</button>
            </form>
        </div>
    </header>

    {}

    <section class="card">
        <h2>Add Student or Admin Account</h2>
        <form method="post" action="/admin/users/create" class="create-grid">
            <input type="text" name="username" placeholder="Username (e.g. student2)" class="inp" required pattern="[a-zA-Z0-9_-]+">
            <input type="text" name="full_name" placeholder="Full Name (e.g. Aarav Sharma)" class="inp" required>
            <input type="password" name="password" placeholder="Password" class="inp" required>
            <select name="role" class="inp">
                <option value="student">Student</option>
                <option value="admin">Admin</option>
            </select>
            <input type="number" name="quota_mb" value="500" min="10" max="50000" class="inp" title="Quota in MB">
            <button type="submit" class="btn btn-primary">+ Create User & Vault</button>
        </form>
    </section>

    <section class="card">
        <h2>Users & Deduplicated Workspaces ({})</h2>
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>User ID</th>
                        <th>Profile, Quota & Password Reset</th>
                        <th>Logical Usage</th>
                        <th>Workspace & Account Actions</th>
                    </tr>
                </thead>
                <tbody>{}</tbody>
            </table>
        </div>
    </section>

    <div class="two-col">
        <section class="card">
            <h2>Live Lab Sessions</h2>
            <table>
                <thead><tr><th>User</th><th>PC Hostname</th><th>Unlocked At</th></tr></thead>
                <tbody>{}</tbody>
            </table>
        </section>

        <section class="card">
            <h2>Recent Lab Audit Logs</h2>
            <table>
                <thead><tr><th>Actor</th><th>Event</th><th>PC</th><th>Details</th><th>Time</th></tr></thead>
                <tbody>{}</tbody>
            </table>
        </section>
    </div>
</div>
</body>
</html>"#,
        CSS,
        cas_chunks,
        cas_disk_mb,
        banner,
        users.len(),
        user_rows_html,
        session_rows_html,
        audit_rows_html
    );

    Html(html).into_response()
}

pub async fn admin_login(
    State(db): State<Arc<Db>>,
    Form(form): Form<AdminLoginForm>,
) -> impl IntoResponse {
    match db.authenticate_admin(form.username.trim(), &form.password) {
        Ok(token) => {
            let cookie = format!(
                "howr_admin_token={}; Path=/admin; HttpOnly; SameSite=Strict",
                token
            );
            ([(header::SET_COOKIE, cookie)], Redirect::to("/admin")).into_response()
        }
        Err(msg) => Redirect::to(&format!("/admin?err={}", url_encode(msg))).into_response(),
    }
}

pub async fn admin_logout(State(db): State<Arc<Db>>, headers: HeaderMap) -> impl IntoResponse {
    if let Some(token) = extract_admin_cookie(&headers) {
        db.delete_session(&token);
    }
    (
        [(
            header::SET_COOKIE,
            "howr_admin_token=; Path=/admin; Max-Age=0".to_string(),
        )],
        Redirect::to("/admin"),
    )
}

pub async fn run_gc_action(State(db): State<Arc<Db>>, headers: HeaderMap) -> impl IntoResponse {
    if !is_authenticated(&db, &headers) {
        return Redirect::to("/admin").into_response();
    }

    let stats = cas::run_garbage_collection(Duration::from_secs(60));
    let freed_mb = stats.reclaimed_bytes as f64 / (1024.0 * 1024.0);
    let summary = format!(
        "CAS GC swept {} orphaned chunks ({:.2} MB freed; {} live chunks kept).",
        stats.deleted_chunks, freed_mb, stats.live_chunks
    );
    db.log_admin_event("CAS_GC", &summary);

    Redirect::to(&format!("/admin?msg={}", url_encode(&summary))).into_response()
}

pub async fn undo_user_action(
    State(db): State<Arc<Db>>,
    headers: HeaderMap,
    Form(form): Form<UserActionForm>,
) -> impl IntoResponse {
    if !is_authenticated(&db, &headers) {
        return Redirect::to("/admin").into_response();
    }

    let uname = form.username.trim();
    if uname.contains('/') || uname.contains('\\') || uname.contains("..") {
        return Redirect::to("/admin?err=Invalid+username").into_response();
    }

    match cas::undo_user_manifest(uname) {
        Ok(restored) => {
            let msg = format!(
                "Restored {}'s previous session ({} files).",
                uname,
                restored.files.len()
            );
            db.log_admin_event("UNDO_RESTORED", &msg);
            Redirect::to(&format!("/admin?msg={}", url_encode(&msg))).into_response()
        }
        Err(err) => Redirect::to(&format!("/admin?err={}", url_encode(&err))).into_response(),
    }
}

pub async fn create_user_action(
    State(db): State<Arc<Db>>,
    headers: HeaderMap,
    Form(form): Form<CreateUserForm>,
) -> impl IntoResponse {
    if !is_authenticated(&db, &headers) {
        return Redirect::to("/admin").into_response();
    }

    let uname = form.username.trim();
    if uname.is_empty()
        || uname.contains('/')
        || uname.contains('\\')
        || uname.contains("..")
    {
        return Redirect::to("/admin?err=Invalid+username").into_response();
    }

    match db.create_user(
        uname,
        form.full_name.trim(),
        &form.role,
        &form.password,
        form.quota_mb,
    ) {
        Ok(()) => {
            let _ = cas::save_user_manifest(uname, &WorkspaceManifest::default());
            Redirect::to(&format!(
                "/admin?msg={}",
                url_encode(&format!("Created '{}' and initialized CAS workspace.", uname))
            ))
            .into_response()
        }
        Err(e) => Redirect::to(&format!("/admin?err={}", url_encode(&e))).into_response(),
    }
}

pub async fn update_user_action(
    State(db): State<Arc<Db>>,
    headers: HeaderMap,
    Form(form): Form<UpdateUserForm>,
) -> impl IntoResponse {
    if !is_authenticated(&db, &headers) {
        return Redirect::to("/admin").into_response();
    }

    let active = form.is_active.is_some();
    let pw = if form.new_password.trim().is_empty() {
        None
    } else {
        Some(form.new_password.as_str())
    };

    match db.update_user(form.user_id, form.full_name.trim(), form.quota_mb, active, pw) {
        Ok(()) => Redirect::to("/admin?msg=User+updated+successfully").into_response(),
        Err(e) => Redirect::to(&format!("/admin?err={}", url_encode(&e))).into_response(),
    }
}

pub async fn reset_folder_action(
    State(db): State<Arc<Db>>,
    headers: HeaderMap,
    Form(form): Form<UserActionForm>,
) -> impl IntoResponse {
    if !is_authenticated(&db, &headers) {
        return Redirect::to("/admin").into_response();
    }

    let uname = form.username.trim();
    if uname.contains('/') || uname.contains('\\') || uname.contains("..") {
        return Redirect::to("/admin?err=Invalid+username").into_response();
    }

    let _ = cas::save_user_manifest(uname, &WorkspaceManifest::default());
    db.log_admin_event("VAULT_RESET", &format!("Reset workspace for '{}'", uname));

    Redirect::to(&format!(
        "/admin?msg={}",
        url_encode(&format!("Reset {}'s workspace to empty.", uname))
    ))
    .into_response()
}

pub async fn delete_user_action(
    State(db): State<Arc<Db>>,
    headers: HeaderMap,
    Form(form): Form<UserActionForm>,
) -> impl IntoResponse {
    if !is_authenticated(&db, &headers) {
        return Redirect::to("/admin").into_response();
    }

    if let Some(deleted_uname) = db.delete_user_and_get_username(form.user_id) {
        let user_vault = cas::user_vault_dir(&deleted_uname);
        if user_vault.exists() {
            let _ = fs::remove_dir_all(&user_vault);
        }
        return Redirect::to(&format!(
            "/admin?msg={}",
            url_encode(&format!("Deleted '{}' and wiped workspace.", deleted_uname))
        ))
        .into_response();
    }

    Redirect::to("/admin?err=Cannot+delete+protected+admin+account").into_response()
}

fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            b' ' => "+".to_string(),
            _ => format!("%{:02X}", b),
        })
        .collect()
}

fn render_login_page(err: Option<&str>) -> String {
    let err_html = match err {
        Some(e) => format!(r#"<div class="alert alert-err">{}</div>"#, escape_html(e)),
        None => String::new(),
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>HoWR Admin Sign In</title>
<style>{}</style>
</head>
<body class="center-screen">
<div class="login-card">
    <span class="pill">HoWR</span>
    <h2>Admin Console</h2>
    <p class="muted">Sign in with an administrator account</p>
    {}
    <form method="post" action="/admin/login" class="stack">
        <input type="text" name="username" placeholder="Admin Username" class="inp" required autofocus>
        <input type="password" name="password" placeholder="Password" class="inp" required>
        <button type="submit" class="btn btn-primary">Sign In to Console</button>
    </form>
    <p class="footer-brand">The Northern Power Labs</p>
</div>
</body>
</html>"#,
        CSS, err_html
    )
}

const CSS: &str = r#"
* { box-sizing: border-box; margin: 0; padding: 0; font-family: system-ui, -apple-system, sans-serif; }
body { background: #000000; color: #ffffff; padding: 24px; }
body.center-screen { display: flex; align-items: center; justify-content: center; min-height: 100vh; }
.container { max-width: 1180px; margin: 0 auto; display: flex; flex-direction: column; gap: 20px; }
.topbar { display: flex; justify-content: space-between; align-items: center; background: #141414; padding: 20px 24px; border-radius: 12px; border: 1px solid #2a2a2a; }
.login-card { width: 380px; background: #141414; padding: 32px; border-radius: 14px; border: 1px solid #2a2a2a; text-align: center; }
.stack { display: flex; flex-direction: column; gap: 12px; margin-top: 16px; }
.pill { display: inline-block; background: rgba(16,185,129,0.12); color: #10b981; border: 1px solid rgba(16,185,129,0.45); padding: 3px 12px; border-radius: 999px; font-size: 12px; font-weight: 800; margin-bottom: 6px; }
h1 { font-size: 22px; color: #ffffff; }
h2 { font-size: 16px; margin-bottom: 14px; color: #e5e5e5; }
.muted { color: #8a8a8a; font-size: 12px; }
.footer-brand { color: #666666; font-size: 11px; margin-top: 18px; }
.card { background: #141414; padding: 20px 24px; border-radius: 12px; border: 1px solid #2a2a2a; }
.create-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; }
.inline-form { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
.inp { background: #0a0a0a; border: 1px solid #2e2e2e; color: #ffffff; padding: 8px 10px; border-radius: 7px; font-size: 13px; }
.inp:focus { outline: none; border-color: #10b981; }
.inp-sm { width: 150px; padding: 6px 8px; }
.inp-xs { width: 75px; padding: 6px 8px; }
.chk { font-size: 12px; color: #d4d4d4; display: flex; align-items: center; gap: 4px; accent-color: #10b981; }
.btn { border: none; padding: 8px 14px; border-radius: 7px; font-size: 13px; font-weight: 600; cursor: pointer; }
.btn-primary { background: #7e22ce; color: #ffffff; }
.btn-primary:hover { background: #9333ea; }
.btn-secondary { background: #242424; color: #ffffff; border: 1px solid #383838; }
.btn-secondary:hover { background: #333333; }
.btn-danger { background: #be123c; color: #ffffff; }
.btn-danger:hover { background: #e11d48; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid #262626; vertical-align: middle; }
th { color: #9a9a9a; font-weight: 600; font-size: 12px; }
.badge { padding: 2px 7px; border-radius: 5px; font-size: 10px; font-weight: 700; }
.badge-admin { background: rgba(16,185,129,0.16); color: #34d399; border: 1px solid rgba(16,185,129,0.35); }
.badge-student { background: #242424; color: #d4d4d4; border: 1px solid #383838; }
.dot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: #10b981; margin-right: 6px; }
.two-col { display: grid; grid-template-columns: 1fr 1.4fr; gap: 20px; }
.alert { padding: 10px 14px; border-radius: 8px; font-size: 13px; font-weight: 600; }
.alert-ok { background: rgba(16,185,129,0.15); border: 1px solid rgba(16,185,129,0.45); color: #6ee7b7; }
.alert-err { background: rgba(190,18,60,0.18); border: 1px solid rgba(225,29,72,0.5); color: #fda4af; }
@media (max-width: 900px) { .two-col { grid-template-columns: 1fr; } }
"#;
