// SPDX-License-Identifier: GPL-3.0-or-later
//! One client connection: framed messages with timeouts (INV-13).

use std::time::Duration;

use async_trait::async_trait;
use passgate_backend_api::{LoginUi, VaultError};
use passgate_proto::{ClientMsg, DaemonMsg, FrameError, PromptKind, Response, SecretValue, read_frame, write_frame};
use tokio::net::UnixStream;

/// How long a client may take to send its request.
pub const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a user may take to answer a login prompt.
pub const PROMPT_ANSWER_TIMEOUT: Duration = Duration::from_secs(300);

/// A connected client.
pub struct Conn {
    stream: UnixStream,
}

impl Conn {
    /// Wraps a stream.
    pub fn new(stream: UnixStream) -> Self {
        Self { stream }
    }

    /// The stream (for peer identification).
    pub fn stream(&self) -> &UnixStream {
        &self.stream
    }

    /// Reads the next client message within `timeout`.
    pub async fn recv(&mut self, timeout: Duration) -> Result<ClientMsg, FrameError> {
        match tokio::time::timeout(timeout, read_frame(&mut self.stream)).await {
            Ok(r) => r,
            Err(_) => Err(FrameError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out"))),
        }
    }

    /// Sends a message.
    pub async fn send(&mut self, msg: &DaemonMsg) -> Result<(), FrameError> {
        write_frame(&mut self.stream, msg).await
    }

    /// Sends progress; errors are ignored (the final response will fail too).
    pub async fn progress(&mut self, text: &str) {
        let _ = self.send(&DaemonMsg::Progress(text.to_owned())).await;
    }

    /// Sends the final response.
    pub async fn respond(&mut self, r: Response) {
        let _ = self.send(&DaemonMsg::Response(r)).await;
    }
}

#[async_trait]
impl LoginUi for Conn {
    async fn open_url(&mut self, url: &str) -> Result<(), VaultError> {
        self.send(&DaemonMsg::OpenUrl(url.to_owned())).await.map_err(|e| VaultError::Upstream(e.to_string()))
    }

    async fn progress(&mut self, message: &str) -> Result<(), VaultError> {
        self.send(&DaemonMsg::Progress(message.to_owned())).await.map_err(|e| VaultError::Upstream(e.to_string()))
    }

    async fn prompt(&mut self, kind: PromptKind, message: &str) -> Result<SecretValue, VaultError> {
        self.send(&DaemonMsg::Prompt { kind, message: message.to_owned() })
            .await
            .map_err(|e| VaultError::Upstream(e.to_string()))?;
        match self.recv(PROMPT_ANSWER_TIMEOUT).await {
            Ok(ClientMsg::PromptAnswer(v)) => Ok(v),
            Ok(ClientMsg::Request(_)) => Err(VaultError::Invalid("expected a prompt answer".into())),
            Err(e) => Err(VaultError::Upstream(e.to_string())),
        }
    }
}
