use fastcdc::v2020::FastCDC;
use serde::{Deserialize, Serialize};
use std::{
    env,
    fs::{self, File},
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
};
use walkdir::WalkDir;

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub chunks: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct WorkspaceManifest {
    pub dirs: Vec<String>,
    pub files: Vec<FileEntry>,
}

impl WorkspaceManifest {
    pub fn stats(&self) -> (usize, u64) {
        let count = self.files.len();
        let bytes = self.files.iter().map(|f| f.size).sum();
        (count, bytes)
    }
}

pub fn vault_root_dir() -> PathBuf {
    if env::var("HOWR_DEV_PATHS").is_ok() || cfg!(debug_assertions) {
        return PathBuf::from("../server_vault");
    }
    PathBuf::from(r"C:\ProgramData\HoWR\server_vault")
}

pub fn cas_dir() -> PathBuf {
    vault_root_dir().join("cas_chunks")
}

pub fn user_vault_dir(username: &str) -> PathBuf {
    vault_root_dir().join(username)
}

pub fn init_cas_store() {
    fs::create_dir_all(cas_dir()).expect("Failed to create cas_chunks directory");
}

pub fn chunk_exists(hash: &str) -> bool {
    if !is_valid_hash(hash) {
        return false;
    }
    cas_dir().join(format!("{}.zst", hash)).exists()
}

pub fn is_valid_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit())
}

pub fn store_raw_chunk(raw_bytes: &[u8]) -> Result<String, String> {
    let hash = blake3::hash(raw_bytes).to_hex().to_string();
    let dest = cas_dir().join(format!("{}.zst", hash));
    if !dest.exists() {
        let compressed = zstd::stream::encode_all(Cursor::new(raw_bytes), 3)
            .map_err(|e| format!("zstd encode error: {}", e))?;
        let tmp = cas_dir().join(format!("{}.zst.tmp", hash));
        fs::write(&tmp, &compressed).map_err(|e| format!("Chunk write failed: {}", e))?;
        fs::rename(&tmp, &dest).map_err(|e| format!("Chunk rename failed: {}", e))?;
    }
    Ok(hash)
}

pub fn verify_and_store_zst_chunk(expected_hash: &str, zst_bytes: &[u8]) -> Result<(), String> {
    if !is_valid_hash(expected_hash) {
        return Err("Invalid BLAKE3 hash format".to_string());
    }
    let dest = cas_dir().join(format!("{}.zst", expected_hash));
    if dest.exists() {
        return Ok(());
    }

    let raw = zstd::stream::decode_all(Cursor::new(zst_bytes))
        .map_err(|e| format!("Corrupt zstd chunk: {}", e))?;
    let actual_hash = blake3::hash(&raw).to_hex().to_string();
    if actual_hash != expected_hash {
        return Err("BLAKE3 integrity mismatch".to_string());
    }

    let tmp = cas_dir().join(format!("{}.zst.tmp", expected_hash));
    fs::write(&tmp, zst_bytes).map_err(|e| format!("Chunk write failed: {}", e))?;
    fs::rename(&tmp, &dest).map_err(|e| format!("Chunk rename failed: {}", e))?;
    Ok(())
}

pub fn read_zst_chunk(hash: &str) -> Result<Vec<u8>, String> {
    if !is_valid_hash(hash) {
        return Err("Invalid hash".to_string());
    }
    let path = cas_dir().join(format!("{}.zst", hash));
    fs::read(&path).map_err(|_| "Chunk not found".to_string())
}

pub fn ingest_file(path: &Path) -> Result<Vec<String>, String> {
    let mut f = File::open(path).map_err(|e| format!("Open failed: {}", e))?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)
        .map_err(|e| format!("Read failed: {}", e))?;

    if data.is_empty() {
        let h = store_raw_chunk(&[])?;
        return Ok(vec![h]);
    }

    let chunker = FastCDC::new(&data, 8192, 16384, 65536);
    let mut hashes = Vec::new();
    for chunk in chunker {
        let slice = &data[chunk.offset..chunk.offset + chunk.length];
        let h = store_raw_chunk(slice)?;
        hashes.push(h);
    }
    Ok(hashes)
}

pub fn load_user_manifest(username: &str) -> WorkspaceManifest {
    let manifest_path = user_vault_dir(username).join("manifest.json");
    if let Ok(json_str) = fs::read_to_string(&manifest_path) {
        if let Ok(m) = serde_json::from_str::<WorkspaceManifest>(&json_str) {
            return m;
        }
    }
    WorkspaceManifest::default()
}

pub fn save_user_manifest(username: &str, manifest: &WorkspaceManifest) -> Result<(), String> {
    let user_dir = user_vault_dir(username);
    fs::create_dir_all(&user_dir).map_err(|e| format!("Create user dir failed: {}", e))?;
    let manifest_path = user_dir.join("manifest.json");
    let tmp_path = user_dir.join("manifest.json.tmp");
    let json = serde_json::to_string_pretty(manifest)
        .map_err(|e| format!("Manifest serialize failed: {}", e))?;
    let mut f = File::create(&tmp_path).map_err(|e| format!("Temp manifest failed: {}", e))?;
    f.write_all(json.as_bytes())
        .map_err(|e| format!("Write manifest failed: {}", e))?;
    fs::rename(&tmp_path, &manifest_path)
        .map_err(|e| format!("Promote manifest failed: {}", e))?;
    Ok(())
}

/// Merges a crashed Desktop scan directly into the user's regular manifest.json
/// inside a top-level `Recovery_<timestamp>` folder.
pub fn merge_recovery_into_manifest(
    username: &str,
    folder_name: &str,
    crashed_manifest: &WorkspaceManifest,
) -> Result<(), String> {
    let mut existing = load_user_manifest(username);

    if !existing.dirs.iter().any(|d| d == folder_name) {
        existing.dirs.push(folder_name.to_string());
    }
    for dir in &crashed_manifest.dirs {
        let prefixed = format!("{}/{}", folder_name, dir);
        if !existing.dirs.iter().any(|d| d == &prefixed) {
            existing.dirs.push(prefixed);
        }
    }
    for file in &crashed_manifest.files {
        existing.files.push(FileEntry {
            path: format!("{}/{}", folder_name, file.path),
            size: file.size,
            chunks: file.chunks.clone(),
        });
    }

    save_user_manifest(username, &existing)
}

pub fn migrate_legacy_vaults() {
    let vault_root = vault_root_dir();
    let entries = match fs::read_dir(&vault_root) {
        Ok(e) => e,
        Err(_) => return,
    };

    for entry in entries.filter_map(|e| e.ok()) {
        let user_path = entry.path();
        if !user_path.is_dir() {
            continue;
        }
        let uname = match user_path.file_name().and_then(|n| n.to_str()) {
            Some(n) if n != "cas_chunks" => n.to_string(),
            _ => continue,
        };

        let legacy_wrkn = user_path.join("wrkn");
        let manifest_file = user_path.join("manifest.json");

        if legacy_wrkn.exists() && !manifest_file.exists() {
            let mut manifest = WorkspaceManifest::default();
            for item in WalkDir::new(&legacy_wrkn).into_iter().filter_map(|e| e.ok()) {
                let p = item.path();
                let rel = match p.strip_prefix(&legacy_wrkn) {
                    Ok(r) if !r.as_os_str().is_empty() => r.to_string_lossy().replace('\\', "/"),
                    _ => continue,
                };
                if p.is_dir() {
                    manifest.dirs.push(rel);
                } else if p.is_file() {
                    let size = p.metadata().map(|m| m.len()).unwrap_or(0);
                    if let Ok(chunks) = ingest_file(p) {
                        manifest.files.push(FileEntry {
                            path: rel,
                            size,
                            chunks,
                        });
                    }
                }
            }
            if save_user_manifest(&uname, &manifest).is_ok() {
                println!(
                    "Migrated '{}' legacy wrkn ({} files) into BLAKE3 CAS store",
                    uname,
                    manifest.files.len()
                );
            }
        }
    }
}

pub fn cas_pool_stats() -> (usize, String) {
    let mut count = 0usize;
    let mut bytes = 0u64;
    if let Ok(entries) = fs::read_dir(cas_dir()) {
        for e in entries.filter_map(|r| r.ok()) {
            if e.path().is_file() {
                count += 1;
                bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    (count, format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0)))
}