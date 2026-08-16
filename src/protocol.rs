use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Serialize, Deserialize)]
#[allow(clippy::enum_variant_names)]
pub enum Request {
    Exec {
        cmd: String,
        args: Vec<String>,
        envs: HashMap<String, String>,
    },
    Shell {
        script: String,
    },
    TransferStart {
        relative_path: String,
        size: u64,
        hash: [u8; 32],
    },
    TransferChunk {
        chunk: Vec<u8>,
    },
    PullRequest {
        relative_path: String,
    },
    ListFiles,
    RemoteWrite {
        variable_name: String,
        value_json: String,
        relative_path: String,
    },
    RemoteRead {
        relative_path: String,
    },
    SetEnv {
        name: String,
        value: String,
    },
    PtyStart {
        cols: u16,
        rows: u16,
        cmd: String,
        args: Vec<String>,
    },
    PtyInput {
        data: Vec<u8>,
    },
    PtyResize {
        cols: u16,
        rows: u16,
    },
    PtyEnd,
}

#[derive(Debug, Serialize, Deserialize)]
#[allow(clippy::enum_variant_names)]
pub enum Response {
    ExecResult {
        stdout: String,
        stderr: String,
        exit_code: i32,
    },
    TransferAck,
    PullResponse {
        exists: bool,
        size: u64,
        hash: [u8; 32],
    },
    PullChunk {
        chunk: Vec<u8>,
    },
    FileList {
        files: Vec<FileInfo>,
    },
    RemoteReadResponse {
        value_json: String,
    },
    PtyStarted,
    PtyOutput {
        data: Vec<u8>,
    },
    PtyExit {
        exit_code: i32,
    },
    Ok,
    Error(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileInfo {
    pub relative_path: String,
    pub size: u64,
    pub hash: [u8; 32],
}
