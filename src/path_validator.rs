use std::path::{Path, PathBuf};

/// Resolves `user_path` relative to `base_dir`, strictly preventing directory
/// traversal outside of the `base_dir`.
pub fn validate_and_resolve_path(base_dir: &Path, user_path: &str) -> Result<PathBuf, String> {
    // 1. Get canonical base dir.
    let base_canonical = base_dir
        .canonicalize()
        .map_err(|e| format!("Invalid base directory '{}': {}", base_dir.display(), e))?;

    let path = Path::new(user_path);

    // 2. Reject absolute user path or drive letters.
    if path.is_absolute() {
        return Err("Absolute paths are strictly forbidden for remote operations".to_string());
    }

    // 3. Resolve components, catching ".." traversal attempts.
    let mut resolved = base_canonical.clone();
    for component in path.components() {
        match component {
            std::path::Component::Normal(c) => {
                resolved.push(c);
            }
            std::path::Component::ParentDir => {
                if resolved == base_canonical {
                    return Err(
                        "Directory traversal attempt blocked (tried to escape shared directory)"
                            .to_string(),
                    );
                }
                resolved.pop();
            }
            std::path::Component::CurDir => {}
            std::path::Component::Prefix(_) | std::path::Component::RootDir => {
                return Err("Root or prefix directories are forbidden".to_string());
            }
        }
    }

    // 4. Double safeguard: check prefix.
    if !resolved.starts_with(&base_canonical) {
        return Err("Directory traversal attempt blocked".to_string());
    }

    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_valid_paths() {
        let dir = tempdir().unwrap();
        let base = dir.path();

        let path1 = validate_and_resolve_path(base, "hello.txt").unwrap();
        assert_eq!(path1, base.canonicalize().unwrap().join("hello.txt"));

        let path2 = validate_and_resolve_path(base, "sub/dir/file.txt").unwrap();
        assert_eq!(path2, base.canonicalize().unwrap().join("sub/dir/file.txt"));

        let path3 = validate_and_resolve_path(base, "sub/../hello.txt").unwrap();
        assert_eq!(path3, base.canonicalize().unwrap().join("hello.txt"));
    }

    #[test]
    fn test_directory_traversal_blocked() {
        let dir = tempdir().unwrap();
        let base = dir.path();

        assert!(validate_and_resolve_path(base, "../traversal.txt").is_err());
        assert!(validate_and_resolve_path(base, "sub/../../traversal.txt").is_err());
        assert!(validate_and_resolve_path(base, "/absolute/path").is_err());
    }
}
