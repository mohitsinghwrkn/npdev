use fastcdc::v2020::FastCDC;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{Cursor, Read, Write},
    path::Path,
};
use walkdir::WalkDir;

pub const CAS_DIR: &str = "../server_vault/cas_chunks";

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

pub fn init_cas_store() {
    fs::create_dir_all(CAS_DIR).expect("Failed to create cas_chunks directory");
}

pub fn chunk_exists(hash: &str) -> bool {
    if !is_valid_hash(hash) {
        return false;
    }
    Path::new(&format!("{}/{}.zst", CAS_DIR, hash)).exists()
}

pub fn is_valid_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit())
}

/// Compresses raw bytes with zstd and stores in cas_chunks/<blake3>.zst if not already present
pub fn store_raw_chunk(raw_bytes: &[u8]) -> Result<String, String> {
    let hash = blake3::hash(raw_bytes).to_hex().to_string();
    let dest = format!("{}/{}.zst", CAS_DIR, hash);
    if !Path::new(&dest).exists() {
        let compressed = zstd::stream::encode_all(Cursor::new(raw_bytes), 3)
            .map_err(|e| format!("zstd encode error: {}", e))?;
        let tmp = format!("{}.tmp", dest);
        fs::write(&tmp, &compressed).map_err(|e| format!("Chunk write failed: {}", e))?;
        fs::rename(&tmp, &dest).map_err(|e| format!("Chunk rename failed: {}", e))?;
    }
    Ok(hash)
}

/// Accepts already zstd-compressed bytes from client, decompresses to verify BLAKE3 hash, and stores
pub fn verify_and_store_zst_chunk(expected_hash: &str, zst_bytes: &[u8]) -> Result<(), String> {
    if !is_valid_hash(expected_hash) {
        return Err("Invalid BLAKE3 hash format".to_string());
    }
    let dest = format!("{}/{}.zst", CAS_DIR, expected_hash);
    if Path::new(&dest).exists() {
        return Ok(());
    }

    let raw = zstd::stream::decode_all(Cursor::new(zst_bytes))
        .map_err(|e| format!("Corrupt zstd chunk: {}", e))?;
    let actual_hash = blake3::hash(&raw).to_hex().to_string();
    if actual_hash != expected_hash {
        return Err("BLAKE3 integrity mismatch".to_string());
    }

    let tmp = format!("{}.tmp", dest);
    fs::write(&tmp, zst_bytes).map_err(|e| format!("Chunk write failed: {}", e))?;
    fs::rename(&tmp, &dest).map_err(|e| format!("Chunk rename failed: {}", e))?;
    Ok(())
}

pub fn read_zst_chunk(hash: &str) -> Result<Vec<u8>, String> {
    if !is_valid_hash(hash) {
        return Err("Invalid hash".to_string());
    }
    let path = format!("{}/{}.zst", CAS_DIR, hash);
    fs::read(&path).map_err(|_| "Chunk not found".to_string())
}

/// Slices a single file on disk using FastCDC (8KB min / 16KB avg / 64KB max) and ingests chunks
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
    let manifest_path = format!("../server_vault/{}/manifest.json", username);
    if let Ok(json_str) = fs::read_to_string(&manifest_path) {
        if let Ok(m) = serde_json::from_str::<WorkspaceManifest>(&json_str) {
            return m;
        }
    }
    WorkspaceManifest::default()
}

pub fn save_user_manifest(username: &str, manifest: &WorkspaceManifest) -> Result<(), String> {
    let user_dir = format!("../server_vault/{}", username);
    fs::create_dir_all(&user_dir).map_err(|e| format!("Create user dir failed: {}", e))?;
    let manifest_path = format!("{}/manifest.json", user_dir);
    let tmp_path = format!("{}/manifest.json.tmp", user_dir);
    let json = serde_json::to_string_pretty(manifest)
        .map_err(|e| format!("Manifest serialize failed: {}", e))?;
    let mut f = File::create(&tmp_path).map_err(|e| format!("Temp manifest failed: {}", e))?;
    f.write_all(json.as_bytes())
        .map_err(|e| format!("Write manifest failed: {}", e))?;
    fs::rename(&tmp_path, &manifest_path)
        .map_err(|e| format!("Promote manifest failed: {}", e))?;
    Ok(())
}

/// One-time automatic migration: converts any legacy server_vault/<user>/wrkn folder into CAS + manifest.json
pub fn migrate_legacy_vaults() {
    let vault_root = Path::new("../server_vault");
    let entries = match fs::read_dir(vault_root) {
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

/// Returns (unique_chunk_count, physical_disk_mb_string) across the entire shared CAS store
pub fn cas_pool_stats() -> (usize, String) {
    let mut count = 0usize;
    let mut bytes = 0u64;
    if let Ok(entries) = fs::read_dir(CAS_DIR) {
        for e in entries.filter_map(|r| r.ok()) {
            if e.path().is_file() {
                count += 1;
                bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    (count, format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0)))
}
