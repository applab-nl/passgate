// SPDX-License-Identifier: GPL-3.0-or-later
//! Relaying upstream login callbacks to a borrowed [`LoginUi`].
//!
//! The upstream handler and provider must be `'static` `Arc`s while the UI
//! is a borrowed `&mut`, so the callbacks send requests over a channel and
//! [`drive`] polls the login future and the channel together.

use std::future::Future;

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use passgate_backend_api::{LoginUi, VaultError};
use passgate_proto::{PromptKind, SecretValue};
use tokio::sync::{mpsc, oneshot};

/// Label of the extra password prompt.
pub const EXTRA_PASSWORD_PROMPT: &str = "Proton Pass extra password";

/// A request from the upstream callbacks to the UI.
pub enum UiRequest {
    /// Open the web login URL.
    OpenUrl(String),
    /// Show progress.
    Progress(String),
    /// Ask for the extra password.
    ExtraPassword(oneshot::Sender<Result<SecretValue, VaultError>>),
}

/// Implements the upstream [`pass::AuthEventHandler`] and
/// [`pass::CredentialProvider`] by sending [`UiRequest`]s.
#[derive(Clone)]
pub struct Relay {
    tx: mpsc::UnboundedSender<UiRequest>,
}

impl Relay {
    /// A relay and the receiving end of its requests.
    pub fn new() -> (Self, mpsc::UnboundedReceiver<UiRequest>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Self { tx }, rx)
    }

    fn progress(&self, message: &str) {
        let _ = self.tx.send(UiRequest::Progress(message.to_owned()));
    }
}

#[async_trait]
impl pass::AuthEventHandler for Relay {
    async fn on_web_login_url_generated(&self, url: &str) -> Result<()> {
        self.tx.send(UiRequest::OpenUrl(url.to_owned())).map_err(|_| anyhow!("login cancelled"))
    }
    async fn on_poll_progress(&self, attempt: u32, max_attempts: u32) -> Result<()> {
        self.progress(&format!("waiting for the browser login ({attempt}/{max_attempts})"));
        Ok(())
    }
    async fn on_web_auth_succeeded(&self) -> Result<()> {
        self.progress("browser login confirmed");
        Ok(())
    }
    async fn on_auth_success(&self, message: &str) -> Result<()> {
        self.progress(message);
        Ok(())
    }
    async fn on_extra_password_required(&self) -> Result<()> {
        self.progress("this account needs its Proton Pass extra password");
        Ok(())
    }
    async fn on_info(&self, message: &str) -> Result<()> {
        self.progress(message);
        Ok(())
    }
    async fn on_warning(&self, message: &str) -> Result<()> {
        self.progress(&format!("warning: {message}"));
        Ok(())
    }
    async fn on_error(&self, message: &str) -> Result<()> {
        self.progress(&format!("error: {message}"));
        Ok(())
    }
}

#[async_trait]
impl pass::CredentialProvider for Relay {
    async fn get_extra_password(&self) -> Result<String> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(UiRequest::ExtraPassword(tx)).map_err(|_| anyhow!("login cancelled"))?;
        let value =
            rx.await.map_err(|_| anyhow!("login cancelled"))?.map_err(|_| anyhow!("no extra password given"))?;
        // Upstream wants a plain String; this copy is not zeroized by us.
        Ok(value.expose().to_owned())
    }

    async fn get_personal_access_token(&self) -> Result<String> {
        Err(anyhow!("personal access token login is not supported"))
    }
}

async fn serve(ui: &mut dyn LoginUi, req: UiRequest) -> Result<(), VaultError> {
    match req {
        UiRequest::OpenUrl(url) => ui.open_url(&url).await,
        UiRequest::Progress(m) => ui.progress(&m).await,
        UiRequest::ExtraPassword(reply) => {
            let answer = ui.prompt(PromptKind::Secret, EXTRA_PASSWORD_PROMPT).await;
            let failed = answer.is_err();
            let _ = reply.send(answer);
            if failed { Err(VaultError::Invalid("no extra password given".into())) } else { Ok(()) }
        }
    }
}

/// Polls `login` while serving the UI requests it produces. A UI failure
/// aborts (drops) the login. Remaining progress messages are delivered
/// after the login finished.
pub async fn drive<T>(
    ui: &mut dyn LoginUi,
    rx: &mut mpsc::UnboundedReceiver<UiRequest>,
    login: impl Future<Output = Result<T>>,
) -> Result<Result<T>, VaultError> {
    let mut login = std::pin::pin!(login);
    let outcome = loop {
        tokio::select! {
            res = &mut login => break res,
            Some(req) = rx.recv() => serve(ui, req).await?,
        }
    };
    while let Ok(req) = rx.try_recv() {
        if let UiRequest::Progress(m) = req {
            ui.progress(&m).await?;
        }
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pass::{AuthEventHandler as _, CredentialProvider as _};

    #[derive(Default)]
    struct Recorder {
        urls: Vec<String>,
        progress: Vec<String>,
        prompts: Vec<String>,
        answer: Option<&'static str>,
    }

    #[async_trait]
    impl LoginUi for Recorder {
        async fn open_url(&mut self, url: &str) -> Result<(), VaultError> {
            self.urls.push(url.to_owned());
            Ok(())
        }
        async fn progress(&mut self, message: &str) -> Result<(), VaultError> {
            self.progress.push(message.to_owned());
            Ok(())
        }
        async fn prompt(&mut self, _kind: PromptKind, message: &str) -> Result<SecretValue, VaultError> {
            self.prompts.push(message.to_owned());
            self.answer.map(|a| SecretValue::new(a.to_owned())).ok_or(VaultError::Invalid("cancelled".into()))
        }
    }

    #[tokio::test]
    async fn relays_url_progress_and_extra_password() {
        let (relay, mut rx) = Relay::new();
        let mut ui = Recorder { answer: Some("xpw"), ..Default::default() };
        let r = relay.clone();
        let out = drive(&mut ui, &mut rx, async move {
            r.on_web_login_url_generated("https://account.proton.me/x").await?;
            r.on_poll_progress(1, 60).await?;
            let pw = r.get_extra_password().await?;
            r.on_info("done").await?;
            Ok(pw)
        })
        .await
        .expect("ui ok")
        .expect("login ok");
        assert_eq!(out, "xpw");
        assert_eq!(ui.urls, ["https://account.proton.me/x"]);
        assert_eq!(ui.prompts, [EXTRA_PASSWORD_PROMPT]);
        assert_eq!(ui.progress, ["waiting for the browser login (1/60)", "done"]);
    }

    #[tokio::test]
    async fn cancelled_prompt_aborts_login() {
        let (relay, mut rx) = Relay::new();
        let mut ui = Recorder::default();
        let r = relay.clone();
        let res = drive(&mut ui, &mut rx, async move { r.get_extra_password().await }).await;
        assert!(matches!(res, Err(VaultError::Invalid(_))));
    }

    #[tokio::test]
    async fn pat_is_not_supported() {
        let (relay, _rx) = Relay::new();
        assert!(relay.get_personal_access_token().await.is_err());
    }
}
