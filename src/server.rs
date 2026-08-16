use crate::path_validator::validate_and_resolve_path;
use crate::protocol::{Request, Response};
use crate::sync::list_shared_files;
use anyhow::Result;
use sha2::Digest;
use simple_network::security::pqc::{secure_server, Identity, SecureConnection};
use simple_network::transport::tcp::TcpTransport;
use simple_network::transport::traits::Transport;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub async fn start_server(
    listen_addr: &str,
    shared_dir: &Path,
    identity: Identity,
    client_vk: Vec<u8>,
) -> Result<()> {
    // Ensure shared_dir exists and get its canonical path
    std::fs::create_dir_all(shared_dir)?;
    let canonical_shared = shared_dir.canonicalize()?;
    println!(
        "Starting PQC server on {}, shared directory: {}",
        listen_addr,
        canonical_shared.display()
    );

    let transport = TcpTransport;
    let mut listener = transport.bind(listen_addr).await?;

    loop {
        let conn = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Accept failed: {}", e);
                continue;
            }
        };

        let identity_clone = match identity.export() {
            Ok((sk, vk)) => Identity::from_bytes(&sk, &vk)?,
            Err(e) => {
                eprintln!("Failed to clone identity: {}", e);
                continue;
            }
        };
        let client_vk_clone = client_vk.clone();
        let canonical_shared_clone = canonical_shared.clone();

        tokio::spawn(async move {
            println!("New connection accepted, starting PQC handshake...");
            let mut secure_conn = match secure_server(conn, identity_clone, client_vk_clone).await {
                Ok(sc) => sc,
                Err(e) => {
                    eprintln!("PQC handshake failed: {}", e);
                    return;
                }
            };
            println!("Handshake successful, session secured.");

            if let Err(e) = handle_client(&mut secure_conn, &canonical_shared_clone).await {
                eprintln!("Session error: {}", e);
            }
            println!("Session closed.");
        });
    }
}

async fn handle_client(conn: &mut SecureConnection, shared_dir: &Path) -> Result<()> {
    let mut session_envs = HashMap::new();
    let mut file_writer: Option<(File, PathBuf)> = None;
    let mut expected_bytes = 0;
    let mut received_bytes = 0;

    loop {
        let req_bytes = match conn.recv().await {
            Ok(b) => b,
            Err(_) => break, // Connection closed cleanly
        };

        let req: Request = match serde_json::from_slice(&req_bytes) {
            Ok(r) => r,
            Err(e) => {
                send_response(conn, Response::Error(format!("Malformed request: {}", e))).await?;
                continue;
            }
        };

        match req {
            Request::SetEnv { name, value } => {
                session_envs.insert(name, value);
                send_response(conn, Response::Ok).await?;
            }
            Request::Exec { cmd, args, envs } => {
                let mut all_envs = session_envs.clone();
                all_envs.extend(envs);
                let resp = run_cmd(&cmd, &args, &all_envs, shared_dir);
                send_response(conn, resp).await?;
            }
            Request::Shell { script } => {
                let resp = run_shell(&script, &session_envs, shared_dir);
                send_response(conn, resp).await?;
            }
            Request::PtyStart {
                cols,
                rows,
                cmd,
                args,
            } => {
                let pty_system = portable_pty::native_pty_system();
                let pair = match pty_system.openpty(portable_pty::PtySize {
                    rows,
                    cols,
                    pixel_width: 0,
                    pixel_height: 0,
                }) {
                    Ok(p) => p,
                    Err(e) => {
                        send_response(conn, Response::Error(format!("Failed to open PTY: {}", e)))
                            .await?;
                        continue;
                    }
                };

                let mut cmd_builder = portable_pty::CommandBuilder::new(&cmd);
                cmd_builder.args(&args);
                cmd_builder.cwd(shared_dir);
                for (k, v) in &session_envs {
                    cmd_builder.env(k, v);
                }

                let mut child = match pair.slave.spawn_command(cmd_builder) {
                    Ok(c) => c,
                    Err(e) => {
                        send_response(
                            conn,
                            Response::Error(format!("Failed to spawn command in PTY: {}", e)),
                        )
                        .await?;
                        continue;
                    }
                };

                let mut reader = match pair.master.try_clone_reader() {
                    Ok(r) => r,
                    Err(e) => {
                        send_response(
                            conn,
                            Response::Error(format!("Failed to clone PTY reader: {}", e)),
                        )
                        .await?;
                        continue;
                    }
                };

                let mut writer = match pair.master.take_writer() {
                    Ok(w) => w,
                    Err(e) => {
                        send_response(
                            conn,
                            Response::Error(format!("Failed to get PTY writer: {}", e)),
                        )
                        .await?;
                        continue;
                    }
                };

                send_response(conn, Response::PtyStarted).await?;

                let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    loop {
                        match reader.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if tx.blocking_send(buf[..n].to_vec()).is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                });

                loop {
                    tokio::select! {
                        Some(output_bytes) = rx.recv() => {
                            if send_response(conn, Response::PtyOutput { data: output_bytes }).await.is_err() {
                                break;
                            }
                        }
                        req_res = conn.recv() => {
                            let req_bytes = match req_res {
                                Ok(b) => b,
                                Err(_) => break,
                            };
                            let sub_req: Request = match serde_json::from_slice(&req_bytes) {
                                Ok(r) => r,
                                Err(_) => continue,
                            };

                            match sub_req {
                                Request::PtyInput { data } => {
                                    let _ = writer.write_all(&data);
                                    let _ = writer.flush();
                                }
                                Request::PtyResize { cols, rows } => {
                                    let _ = pair.master.resize(portable_pty::PtySize {
                                        rows,
                                        cols,
                                        pixel_width: 0,
                                        pixel_height: 0,
                                    });
                                }
                                Request::PtyEnd => break,
                                _ => {}
                            }
                        }
                    }

                    if let Ok(Some(status)) = child.try_wait() {
                        let code = status.exit_code() as i32;
                        let _ = send_response(conn, Response::PtyExit { exit_code: code }).await;
                        break;
                    }
                }
            }
            Request::TransferStart {
                relative_path,
                size,
                hash: _,
            } => match validate_and_resolve_path(shared_dir, &relative_path) {
                Ok(resolved_path) => {
                    if let Some(parent) = resolved_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let file = File::create(&resolved_path)?;
                    file_writer = Some((file, resolved_path));
                    expected_bytes = size;
                    received_bytes = 0;
                    send_response(conn, Response::TransferAck).await?;
                }
                Err(e) => {
                    send_response(
                        conn,
                        Response::Error(format!("Path validation failed: {}", e)),
                    )
                    .await?;
                }
            },
            Request::TransferChunk { chunk } => {
                if let Some((ref mut file, _)) = file_writer {
                    file.write_all(&chunk)?;
                    received_bytes += chunk.len() as u64;
                    if received_bytes >= expected_bytes {
                        file_writer = None;
                    }
                    send_response(conn, Response::TransferAck).await?;
                } else {
                    send_response(
                        conn,
                        Response::Error("No active transfer session".to_string()),
                    )
                    .await?;
                }
            }
            Request::PullRequest { relative_path } => {
                match validate_and_resolve_path(shared_dir, &relative_path) {
                    Ok(resolved_path) => {
                        if resolved_path.is_file() {
                            let size = resolved_path.metadata()?.len();
                            // Compute hash
                            let mut file = File::open(&resolved_path)?;
                            let mut hasher = sha2::Sha256::new();
                            let mut buffer = [0u8; 8192];
                            loop {
                                let n = file.read(&mut buffer)?;
                                if n == 0 {
                                    break;
                                }
                                hasher.update(&buffer[..n]);
                            }
                            let hash: [u8; 32] = hasher.finalize().into();

                            send_response(
                                conn,
                                Response::PullResponse {
                                    exists: true,
                                    size,
                                    hash,
                                },
                            )
                            .await?;

                            // Stream file chunks back
                            let mut file = File::open(&resolved_path)?;
                            let mut buffer = vec![0u8; 1024 * 1024]; // 1MB chunks
                            loop {
                                let n = file.read(&mut buffer)?;
                                if n == 0 {
                                    break;
                                }
                                let chunk_bytes = serde_json::to_vec(&Response::PullChunk {
                                    chunk: buffer[..n].to_vec(),
                                })?;
                                conn.send(&chunk_bytes).await?;
                            }
                        } else {
                            send_response(
                                conn,
                                Response::PullResponse {
                                    exists: false,
                                    size: 0,
                                    hash: [0; 32],
                                },
                            )
                            .await?;
                        }
                    }
                    Err(e) => {
                        send_response(
                            conn,
                            Response::Error(format!("Path validation failed: {}", e)),
                        )
                        .await?;
                    }
                }
            }
            Request::ListFiles => match list_shared_files(shared_dir) {
                Ok(files) => {
                    send_response(conn, Response::FileList { files }).await?;
                }
                Err(e) => {
                    send_response(
                        conn,
                        Response::Error(format!("Failed to list files: {}", e)),
                    )
                    .await?;
                }
            },
            Request::RemoteWrite {
                variable_name: _,
                value_json,
                relative_path,
            } => match validate_and_resolve_path(shared_dir, &relative_path) {
                Ok(resolved_path) => {
                    if let Some(parent) = resolved_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let mut file = File::create(&resolved_path)?;
                    file.write_all(value_json.as_bytes())?;
                    send_response(conn, Response::Ok).await?;
                }
                Err(e) => {
                    send_response(
                        conn,
                        Response::Error(format!("Path validation failed: {}", e)),
                    )
                    .await?;
                }
            },
            Request::RemoteRead { relative_path } => {
                match validate_and_resolve_path(shared_dir, &relative_path) {
                    Ok(resolved_path) => {
                        if resolved_path.is_file() {
                            let mut file = File::open(&resolved_path)?;
                            let mut content = String::new();
                            file.read_to_string(&mut content)?;
                            send_response(
                                conn,
                                Response::RemoteReadResponse {
                                    value_json: content,
                                },
                            )
                            .await?;
                        } else {
                            send_response(conn, Response::Error("File not found".to_string()))
                                .await?;
                        }
                    }
                    Err(e) => {
                        send_response(
                            conn,
                            Response::Error(format!("Path validation failed: {}", e)),
                        )
                        .await?;
                    }
                }
            }
            Request::PtyInput { .. } | Request::PtyResize { .. } | Request::PtyEnd => {
                send_response(conn, Response::Error("No active PTY session".to_string())).await?;
            }
        }
    }
    Ok(())
}

fn run_cmd(
    cmd: &str,
    args: &[String],
    envs: &HashMap<String, String>,
    shared_dir: &Path,
) -> Response {
    let mut command = std::process::Command::new(cmd);
    command.args(args);
    command.current_dir(shared_dir);
    command.envs(envs);

    match command.output() {
        Ok(output) => Response::ExecResult {
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            exit_code: output.status.code().unwrap_or(-1),
        },
        Err(e) => Response::Error(format!("Command execution failed: {}", e)),
    }
}

fn run_shell(script: &str, envs: &HashMap<String, String>, shared_dir: &Path) -> Response {
    let mut command = std::process::Command::new("sh");
    command.arg("-c").arg(script);
    command.current_dir(shared_dir);
    command.envs(envs);

    match command.output() {
        Ok(output) => Response::ExecResult {
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            exit_code: output.status.code().unwrap_or(-1),
        },
        Err(e) => Response::Error(format!("Shell execution failed: {}", e)),
    }
}

async fn send_response(conn: &mut SecureConnection, resp: Response) -> Result<()> {
    let bytes = serde_json::to_vec(&resp)?;
    conn.send(&bytes).await?;
    Ok(())
}
