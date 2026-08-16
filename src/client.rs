use crate::protocol::{Request, Response};
use anyhow::Result;
use limited_core::ast::SecretSource;
use limited_core::remote::{RemoteError, RemoteTransport};
use limited_core::resource::RuntimeValue;
use simple_network::security::pqc::{secure_client, Identity, SecureConnection};
use simple_network::transport::tcp::TcpTransport;
use simple_network::transport::traits::Transport;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use tokio::sync::Mutex;

pub struct ClientSession {
    conn: Mutex<SecureConnection>,
}

impl ClientSession {
    pub async fn connect(addr: &str, identity: Identity, server_vk: Vec<u8>) -> Result<Self> {
        let transport = TcpTransport;
        let tcp_conn = transport.connect(addr).await?;
        let conn = secure_client(tcp_conn, identity, server_vk).await?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub async fn send_req(&self, req: Request) -> Result<Response> {
        let bytes = serde_json::to_vec(&req)?;
        let mut conn = self.conn.lock().await;
        conn.send(&bytes).await?;
        let resp_bytes = conn.recv().await?;
        let resp: Response = serde_json::from_slice(&resp_bytes)?;
        Ok(resp)
    }

    pub async fn send_only(&self, req: &Request) -> Result<()> {
        let bytes = serde_json::to_vec(req)?;
        let mut conn = self.conn.lock().await;
        conn.send(&bytes).await?;
        Ok(())
    }

    pub async fn recv_response(&self) -> Result<Response> {
        let resp_bytes = {
            let mut conn = self.conn.lock().await;
            conn.recv().await?
        };
        let resp: Response = serde_json::from_slice(&resp_bytes)?;
        Ok(resp)
    }

    fn block_on<F: std::future::Future>(&self, f: F) -> F::Output {
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(f))
    }
}

impl RemoteTransport for ClientSession {
    fn exec(&self, _machine: &str, cmd: &str, args: &[String]) -> Result<String, RemoteError> {
        self.block_on(async {
            let resp = self
                .send_req(Request::Exec {
                    cmd: cmd.to_string(),
                    args: args.to_vec(),
                    envs: HashMap::new(),
                })
                .await
                .map_err(|e| RemoteError::Transport(e.to_string()))?;

            match resp {
                Response::ExecResult {
                    stdout,
                    stderr,
                    exit_code,
                } => {
                    if exit_code == 0 {
                        Ok(stdout)
                    } else {
                        Err(RemoteError::CommandFailed {
                            command: cmd.to_string(),
                            exit_code,
                            stderr,
                        })
                    }
                }
                Response::Error(e) => Err(RemoteError::Other(e)),
                _ => Err(RemoteError::Other("Unexpected response type".to_string())),
            }
        })
    }

    fn exec_interactive(
        &self,
        machine: &str,
        cmd: &str,
        args: &[String],
    ) -> Result<(), RemoteError> {
        use crate::tui::{run_tui, TuiSessionEnd};

        self.block_on(async {
            let end = run_tui(self, machine, cmd, args)
                .await
                .map_err(|e| RemoteError::Transport(e.to_string()))?;

            match end {
                TuiSessionEnd::UserDisconnect => Ok(()),
                TuiSessionEnd::PtyExit { exit_code: 0 } => Ok(()),
                TuiSessionEnd::PtyExit { exit_code } => Err(RemoteError::CommandFailed {
                    command: cmd.to_string(),
                    exit_code,
                    stderr: String::new(),
                }),
            }
        })
    }

    fn transfer(&self, _machine: &str, src: &str, dst: &str) -> Result<(), RemoteError> {
        self.block_on(async {
            let path = Path::new(src);
            if !path.is_file() {
                return Err(RemoteError::PathNotFound(src.to_string()));
            }

            let mut file = File::open(path).map_err(|e| RemoteError::Other(e.to_string()))?;
            let size = file
                .metadata()
                .map_err(|e| RemoteError::Other(e.to_string()))?
                .len();

            let resp = self
                .send_req(Request::TransferStart {
                    relative_path: dst.to_string(),
                    size,
                    hash: [0; 32],
                })
                .await
                .map_err(|e| RemoteError::Transport(e.to_string()))?;

            if let Response::Error(e) = resp {
                return Err(RemoteError::Other(e));
            }

            let mut buffer = vec![0u8; 1024 * 1024]; // 1MB chunks
            loop {
                let n = file
                    .read(&mut buffer)
                    .map_err(|e| RemoteError::Other(e.to_string()))?;
                if n == 0 {
                    break;
                }
                let resp = self
                    .send_req(Request::TransferChunk {
                        chunk: buffer[..n].to_vec(),
                    })
                    .await
                    .map_err(|e| RemoteError::Transport(e.to_string()))?;

                if let Response::Error(e) = resp {
                    return Err(RemoteError::Other(e));
                }
            }

            Ok(())
        })
    }

    fn pull(&self, _machine: &str, src: &str, dst: &str) -> Result<(), RemoteError> {
        self.block_on(async {
            let resp = self
                .send_req(Request::PullRequest {
                    relative_path: src.to_string(),
                })
                .await
                .map_err(|e| RemoteError::Transport(e.to_string()))?;

            let (exists, size) = match resp {
                Response::PullResponse {
                    exists,
                    size,
                    hash: _,
                } => (exists, size),
                Response::Error(e) => return Err(RemoteError::Other(e)),
                _ => return Err(RemoteError::Other("Unexpected response".to_string())),
            };

            if !exists {
                return Err(RemoteError::PathNotFound(src.to_string()));
            }

            let path = Path::new(dst);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| RemoteError::Other(e.to_string()))?;
            }
            let mut file = File::create(path).map_err(|e| RemoteError::Other(e.to_string()))?;
            let mut received = 0;

            while received < size {
                let resp_bytes = {
                    let mut conn = self.conn.lock().await;
                    conn.recv()
                        .await
                        .map_err(|e| RemoteError::Transport(e.to_string()))?
                };
                let resp: Response = serde_json::from_slice(&resp_bytes)
                    .map_err(|e| RemoteError::ParseError(e.to_string()))?;

                if let Response::PullChunk { chunk } = resp {
                    file.write_all(&chunk)
                        .map_err(|e| RemoteError::Other(e.to_string()))?;
                    received += chunk.len() as u64;
                } else if let Response::Error(e) = resp {
                    return Err(RemoteError::Other(e));
                } else {
                    return Err(RemoteError::Other("Unexpected response chunk".to_string()));
                }
            }

            Ok(())
        })
    }

    fn shell(&self, _machine: &str, script: &str) -> Result<String, RemoteError> {
        self.block_on(async {
            let resp = self
                .send_req(Request::Shell {
                    script: script.to_string(),
                })
                .await
                .map_err(|e| RemoteError::Transport(e.to_string()))?;

            match resp {
                Response::ExecResult {
                    stdout,
                    stderr,
                    exit_code,
                } => {
                    if exit_code == 0 {
                        Ok(stdout)
                    } else {
                        Err(RemoteError::CommandFailed {
                            command: script.to_string(),
                            exit_code,
                            stderr,
                        })
                    }
                }
                Response::Error(e) => Err(RemoteError::Other(e)),
                _ => Err(RemoteError::Other("Unexpected response type".to_string())),
            }
        })
    }

    fn remote_write(
        &self,
        _machine: &str,
        value: &RuntimeValue,
        path: &str,
    ) -> Result<(), RemoteError> {
        self.block_on(async {
            let value_json =
                serde_json::to_string(value).map_err(|e| RemoteError::ParseError(e.to_string()))?;
            let resp = self
                .send_req(Request::RemoteWrite {
                    variable_name: "".to_string(),
                    value_json,
                    relative_path: path.to_string(),
                })
                .await
                .map_err(|e| RemoteError::Transport(e.to_string()))?;

            match resp {
                Response::Ok => Ok(()),
                Response::Error(e) => Err(RemoteError::Other(e)),
                _ => Err(RemoteError::Other("Unexpected response".to_string())),
            }
        })
    }

    fn remote_read(&self, _machine: &str, path: &str) -> Result<RuntimeValue, RemoteError> {
        self.block_on(async {
            let resp = self
                .send_req(Request::RemoteRead {
                    relative_path: path.to_string(),
                })
                .await
                .map_err(|e| RemoteError::Transport(e.to_string()))?;

            match resp {
                Response::RemoteReadResponse { value_json } => {
                    let val: RuntimeValue = serde_json::from_str(&value_json)
                        .map_err(|e| RemoteError::ParseError(e.to_string()))?;
                    Ok(val)
                }
                Response::Error(e) => Err(RemoteError::Other(e)),
                _ => Err(RemoteError::Other("Unexpected response".to_string())),
            }
        })
    }

    fn set_env(
        &self,
        _machine: &str,
        name: &str,
        source: &SecretSource,
    ) -> Result<(), RemoteError> {
        self.block_on(async {
            let value = match source {
                SecretSource::Env(ident) => std::env::var(&ident.name)
                    .map_err(|_| RemoteError::SecretUnavailable(ident.name.clone()))?,
                SecretSource::CmdSecret { machine: m } => {
                    return Err(RemoteError::SecretUnavailable(format!(
                        "CmdSecret not supported locally for {}",
                        m.name
                    )));
                }
            };

            let resp = self
                .send_req(Request::SetEnv {
                    name: name.to_string(),
                    value,
                })
                .await
                .map_err(|e| RemoteError::Transport(e.to_string()))?;

            match resp {
                Response::Ok => Ok(()),
                Response::Error(e) => Err(RemoteError::Other(e)),
                _ => Err(RemoteError::Other("Unexpected response".to_string())),
            }
        })
    }
}
