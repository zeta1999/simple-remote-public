use crate::protocol::FileInfo;
use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use walkdir::WalkDir;

/// Walk through `base_dir` and collect metadata + hashes of all files.
pub fn list_shared_files(base_dir: &Path) -> Result<Vec<FileInfo>> {
    let mut files = Vec::new();
    let canonical_base = base_dir.canonicalize()?;

    for entry in WalkDir::new(&canonical_base) {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() {
            let relative = path
                .strip_prefix(&canonical_base)?
                .to_str()
                .ok_or_else(|| anyhow!("Non-utf8 path: {:?}", path))?
                .to_string();

            // Compute file hash securely
            let mut file = File::open(path)?;
            let mut hasher = Sha256::new();
            let mut buffer = [0u8; 8192];
            loop {
                let n = file.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buffer[..n]);
            }
            let hash = hasher.finalize().into();
            let size = entry.metadata()?.len();

            files.push(FileInfo {
                relative_path: relative,
                size,
                hash,
            });
        }
    }
    Ok(files)
}
