use anyhow::{anyhow, Result};
use simple_network::security::pqc::Identity;
use simple_secrets::core::entropy::DefaultEntropySource;
use simple_secrets::core::manager::SecretManager;
use simple_secrets::crypto::vdf_kdf::Argon2Params;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub struct VaultManager {
    manager: SecretManager,
    vault_path: PathBuf,
}

impl VaultManager {
    pub fn new(vault_path: &Path) -> Self {
        Self {
            manager: SecretManager::new(Arc::new(DefaultEntropySource)),
            vault_path: vault_path.to_path_buf(),
        }
    }

    pub fn create_or_open(&mut self, password: &str) -> Result<()> {
        if self.vault_path.exists() {
            self.manager
                .open_vault(&self.vault_path, password.as_bytes(), None)
                .map_err(|e| anyhow!("Failed to open vault: {}", e))?;
        } else {
            if let Some(parent) = self.vault_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            self.manager
                .create_vault(
                    &self.vault_path,
                    password.as_bytes(),
                    &Argon2Params::default(),
                    100, // low VDF cost for responsive CLI usage
                    None,
                )
                .map_err(|e| anyhow!("Failed to create vault: {}", e))?;
        }
        Ok(())
    }

    pub fn get_or_create_identity(&mut self) -> Result<Identity> {
        if !self.manager.is_unlocked() {
            return Err(anyhow!("Vault is locked"));
        }

        let sk_opt = self
            .manager
            .get_secret("identity/signing_key")
            .map_err(|e| anyhow!("Secret error: {}", e))?;
        let vk_opt = self
            .manager
            .get_secret("identity/verifying_key")
            .map_err(|e| anyhow!("Secret error: {}", e))?;

        if let (Some(sk), Some(vk)) = (sk_opt, vk_opt) {
            Identity::from_bytes(&sk, &vk)
        } else {
            let id = Identity::generate()?;
            let (sk, vk) = id.export()?;
            self.manager
                .put_secret("identity/signing_key", &sk)
                .map_err(|e| anyhow!("Failed to store signing key: {}", e))?;
            self.manager
                .put_secret("identity/verifying_key", &vk)
                .map_err(|e| anyhow!("Failed to store verifying key: {}", e))?;
            Ok(id)
        }
    }

    pub fn pin_peer(&mut self, peer_name: &str, peer_vk: &[u8]) -> Result<()> {
        if !self.manager.is_unlocked() {
            return Err(anyhow!("Vault is locked"));
        }
        let key_name = format!("peers/{}/verifying_key", peer_name);
        self.manager
            .put_secret(&key_name, peer_vk)
            .map_err(|e| anyhow!("Failed to pin peer key: {}", e))?;
        Ok(())
    }

    pub fn get_pinned_peer(&self, peer_name: &str) -> Result<Vec<u8>> {
        if !self.manager.is_unlocked() {
            return Err(anyhow!("Vault is locked"));
        }
        let key_name = format!("peers/{}/verifying_key", peer_name);
        let vk_opt = self
            .manager
            .get_secret(&key_name)
            .map_err(|e| anyhow!("Secret error: {}", e))?;
        vk_opt.ok_or_else(|| anyhow!("Peer '{}' is not paired/pinned", peer_name))
    }
}
