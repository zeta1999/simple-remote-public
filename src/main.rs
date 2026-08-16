mod client;
mod path_validator;
mod protocol;
mod security;
mod server;
mod sync;
mod tui;

use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use client::ClientSession;
use limited_core::pipeline::Pipeline;
use limited_core::resource::{CostTracker, ExtentEngine, MachineRegistry, ResourceRegistry};
use limited_core::ty::{TyEnv, TypeRegistry};
use protocol::Request;
use security::VaultManager;
use simple_network::security::pqc::pair_exchange;
use simple_network::transport::tcp::TcpTransport;
use simple_network::transport::traits::Transport;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use sync::list_shared_files;

#[derive(Parser)]
#[command(name = "simple-remote")]
#[command(about = "A capability-scoped remote command execution tool over post-quantum secure transport", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a long-term ML-DSA-65 identity and store it in a vault
    IdentityGen {
        #[arg(long, default_value = "vault.bin")]
        vault: PathBuf,
        #[arg(long, env = "SIMPLE_REMOTE_PASSWORD")]
        password: String,
    },
    /// Perform out-of-band mutual verifying-key pairing over a one-time secret code
    Pair {
        #[arg(long, default_value = "vault.bin")]
        vault: PathBuf,
        #[arg(long, env = "SIMPLE_REMOTE_PASSWORD")]
        password: String,
        #[arg(long)]
        peer: String,
        #[arg(long)]
        addr: String,
        #[arg(long)]
        code: String,
        #[arg(long, default_value_t = false)]
        initiator: bool,
    },
    /// Start the remote server daemon
    Server {
        #[arg(long, default_value = "vault.bin")]
        vault: PathBuf,
        #[arg(long, env = "SIMPLE_REMOTE_PASSWORD")]
        password: String,
        #[arg(long)]
        peer: String,
        #[arg(long, default_value = "127.0.0.1:9090")]
        listen: String,
        #[arg(long, default_value = "./remote_shared")]
        shared_dir: PathBuf,
    },
    /// Run a remote command or script via the client
    Client {
        #[command(subcommand)]
        sub: ClientCommands,
    },
}

#[derive(Subcommand)]
enum ClientCommands {
    /// Execute a command remotely with transparent file in/out syncing
    Exec {
        #[arg(long, default_value = "vault.bin")]
        vault: PathBuf,
        #[arg(long, env = "SIMPLE_REMOTE_PASSWORD")]
        password: String,
        #[arg(long)]
        peer: String,
        #[arg(long, default_value = "127.0.0.1:9090")]
        addr: String,
        #[arg(long, default_value = "./local_shared")]
        shared_dir: PathBuf,
        #[arg(long)]
        command: String,
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
    /// Execute a limited-shell DSL script remotely
    RunScript {
        #[arg(long, default_value = "vault.bin")]
        vault: PathBuf,
        #[arg(long, env = "SIMPLE_REMOTE_PASSWORD")]
        password: String,
        #[arg(long)]
        peer: String,
        #[arg(long, default_value = "127.0.0.1:9090")]
        addr: String,
        #[arg(long, default_value = "./local_shared")]
        shared_dir: PathBuf,
        #[arg(long)]
        script: PathBuf,
    },
    /// Interactive SSH-style TUI session (PTY passthrough) for a remote command
    Tui {
        #[arg(long, default_value = "vault.bin")]
        vault: PathBuf,
        #[arg(long, env = "SIMPLE_REMOTE_PASSWORD")]
        password: String,
        #[arg(long)]
        peer: String,
        #[arg(long, default_value = "127.0.0.1:9090")]
        addr: String,
        #[arg(long, default_value = "./local_shared")]
        shared_dir: PathBuf,
        #[arg(long)]
        command: String,
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::IdentityGen { vault, password } => {
            let mut mgr = VaultManager::new(&vault);
            mgr.create_or_open(&password)?;
            let id = mgr.get_or_create_identity()?;
            let vk = id.verifying_key();
            println!("Identity generated/loaded successfully.");
            println!("Public Verifying Key (hex): {}", hex::encode(&vk));
        }
        Commands::Pair {
            vault,
            password,
            peer,
            addr,
            code,
            initiator,
        } => {
            let mut mgr = VaultManager::new(&vault);
            mgr.create_or_open(&password)?;
            let id = mgr.get_or_create_identity()?;

            let transport = TcpTransport;
            let peer_vk = if initiator {
                println!("Connecting to {} for pairing exchange...", addr);
                let mut conn = transport.connect(&addr).await?;
                pair_exchange(&mut conn, &id, &code, true).await?
            } else {
                println!("Listening on {} for pairing exchange...", addr);
                let mut listener = transport.bind(&addr).await?;
                let mut conn = listener.accept().await?;
                pair_exchange(&mut conn, &id, &code, false).await?
            };

            mgr.pin_peer(&peer, &peer_vk)?;
            println!(
                "Pairing successful! Pinned peer '{}' verifying key: {}",
                peer,
                hex::encode(&peer_vk)
            );
        }
        Commands::Server {
            vault,
            password,
            peer,
            listen,
            shared_dir,
        } => {
            let mut mgr = VaultManager::new(&vault);
            mgr.create_or_open(&password)?;
            let id = mgr.get_or_create_identity()?;
            let client_vk = mgr.get_pinned_peer(&peer)?;

            server::start_server(&listen, &shared_dir, id, client_vk).await?;
        }
        Commands::Client { sub } => match sub {
            ClientCommands::Exec {
                vault,
                password,
                peer,
                addr,
                shared_dir,
                command,
                args,
            } => {
                let mut mgr = VaultManager::new(&vault);
                mgr.create_or_open(&password)?;
                let id = mgr.get_or_create_identity()?;
                let server_vk = mgr.get_pinned_peer(&peer)?;

                std::fs::create_dir_all(&shared_dir)?;
                let shared_canonical = shared_dir.canonicalize()?;

                println!("Connecting to server at {}...", addr);
                let client = ClientSession::connect(&addr, id, server_vk).await?;

                // 1. Transparent Sync: Upload local shared files -> remote shared dir
                sync_push(&client, &shared_canonical).await?;

                // 2. Execute command
                println!("Executing remote command: {} {:?}", command, args);
                let resp = client
                    .send_req(Request::Exec {
                        cmd: command,
                        args,
                        envs: std::collections::HashMap::new(),
                    })
                    .await?;

                match resp {
                    protocol::Response::ExecResult {
                        stdout,
                        stderr,
                        exit_code,
                    } => {
                        println!("--- stdout ---");
                        print!("{}", stdout);
                        if !stderr.is_empty() {
                            eprintln!("--- stderr ---");
                            eprint!("{}", stderr);
                        }
                        println!("--- exit code: {} ---", exit_code);
                    }
                    protocol::Response::Error(e) => {
                        eprintln!("Execution error: {}", e);
                    }
                    _ => eprintln!("Unexpected response"),
                }

                // 3. Transparent Sync: Pull output files from remote shared dir -> local shared dir
                sync_pull(&client, &shared_canonical).await?;
            }
            ClientCommands::RunScript {
                vault,
                password,
                peer,
                addr,
                shared_dir,
                script,
            } => {
                let mut mgr = VaultManager::new(&vault);
                mgr.create_or_open(&password)?;
                let id = mgr.get_or_create_identity()?;
                let server_vk = mgr.get_pinned_peer(&peer)?;

                std::fs::create_dir_all(&shared_dir)?;
                let shared_canonical = shared_dir.canonicalize()?;

                let script_content = std::fs::read_to_string(&script)?;

                println!("Connecting to server at {}...", addr);
                let client = Arc::new(ClientSession::connect(&addr, id, server_vk).await?);

                // 1. Pre-execution Sync
                sync_push(&client, &shared_canonical).await?;

                // 2. Run limited-shell pipeline with RealRemoteTransport
                let pipeline = Pipeline::new(
                    Box::leak(Box::new(ResourceRegistry::new())),
                    Box::leak(Box::new(ExtentEngine::new())),
                    Box::leak(Box::new(MachineRegistry::new())),
                    Box::leak(Box::new(TypeRegistry::new())),
                    Box::leak(Box::new(TyEnv::new())),
                    Box::leak(Box::new(CostTracker::new())),
                );

                let result = pipeline.run_with_transport(&script_content, &*client);
                match result {
                    Ok(res) => {
                        println!("Script completed successfully.");
                        println!("Variables snapshot: {:?}", res.execution.variables);
                    }
                    Err(e) => {
                        eprintln!("Script execution failed: {}", e);
                    }
                }

                // 3. Post-execution Sync
                sync_pull(&client, &shared_canonical).await?;
            }
            ClientCommands::Tui {
                vault,
                password,
                peer,
                addr,
                shared_dir,
                command,
                args,
            } => {
                let mut mgr = VaultManager::new(&vault);
                mgr.create_or_open(&password)?;
                let id = mgr.get_or_create_identity()?;
                let server_vk = mgr.get_pinned_peer(&peer)?;

                std::fs::create_dir_all(&shared_dir)?;
                let shared_canonical = shared_dir.canonicalize()?;

                println!("Connecting to server at {}...", addr);
                let client = ClientSession::connect(&addr, id, server_vk).await?;

                sync_push(&client, &shared_canonical).await?;

                let end = tui::run_tui(&client, &peer, &command, &args).await?;
                match end {
                    tui::TuiSessionEnd::PtyExit { exit_code } => {
                        println!("Remote process exited with code {}", exit_code);
                    }
                    tui::TuiSessionEnd::UserDisconnect => {
                        println!("Disconnected from interactive session.");
                    }
                }

                sync_pull(&client, &shared_canonical).await?;
            }
        },
    }

    Ok(())
}

async fn sync_push(client: &ClientSession, shared_dir: &Path) -> Result<()> {
    let local_files = list_shared_files(shared_dir)?;
    let remote_files_resp = client.send_req(Request::ListFiles).await?;
    let remote_files = match remote_files_resp {
        protocol::Response::FileList { files } => files,
        _ => Vec::new(),
    };

    let remote_map: std::collections::HashMap<_, _> = remote_files
        .into_iter()
        .map(|f| (f.relative_path, (f.size, f.hash)))
        .collect();

    for local in local_files {
        let needs_push = match remote_map.get(&local.relative_path) {
            Some(&(r_size, r_hash)) => r_size != local.size || r_hash != local.hash,
            None => true,
        };

        if needs_push {
            println!("Sync push: {}", local.relative_path);
            let full_local = shared_dir.join(&local.relative_path);
            use limited_core::remote::RemoteTransport;
            client
                .transfer("remote", full_local.to_str().unwrap(), &local.relative_path)
                .map_err(|e| anyhow!("Transfer failed: {}", e))?;
        }
    }
    Ok(())
}

async fn sync_pull(client: &ClientSession, shared_dir: &Path) -> Result<()> {
    let remote_files_resp = client.send_req(Request::ListFiles).await?;
    let remote_files = match remote_files_resp {
        protocol::Response::FileList { files } => files,
        _ => Vec::new(),
    };

    let local_files = list_shared_files(shared_dir)?;
    let local_map: std::collections::HashMap<_, _> = local_files
        .into_iter()
        .map(|f| (f.relative_path, (f.size, f.hash)))
        .collect();

    for remote in remote_files {
        let needs_pull = match local_map.get(&remote.relative_path) {
            Some(&(l_size, l_hash)) => l_size != remote.size || l_hash != remote.hash,
            None => true,
        };

        if needs_pull {
            println!("Sync pull: {}", remote.relative_path);
            let full_local = shared_dir.join(&remote.relative_path);
            use limited_core::remote::RemoteTransport;
            client
                .pull(
                    "remote",
                    &remote.relative_path,
                    full_local.to_str().unwrap(),
                )
                .map_err(|e| anyhow!("Pull failed: {}", e))?;
        }
    }
    Ok(())
}

mod hex {
    pub fn encode(data: &[u8]) -> String {
        let mut s = String::with_capacity(data.len() * 2);
        for b in data {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }
}
