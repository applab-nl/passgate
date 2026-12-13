// SPDX-License-Identifier: GPL-3.0-or-later
//! Talking to the daemon: connect, verify the peer (INV-8), one request.

use std::io::{BufRead as _, Write as _};
use std::os::fd::AsFd;
use std::path::Path;
use std::time::Duration;

use passgate_backend_api::{DaemonVerifier, PeerInfo};
use passgate_proto::{ClientMsg, DaemonMsg, PromptKind, Request, Response, SecretValue, read_frame, write_frame};
use tokio::net::UnixStream;

use crate::exit::Failure;

/// Normal request budget (daemon allows 90 s plus slack).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(95);
/// Login budget.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(11 * 60 + 5);

#[cfg(feature = "insecure-dev")]
#[allow(clippy::unnecessary_wraps)] // same signature as the production variant
fn verifier() -> Result<Box<dyn DaemonVerifier>, Failure> {
    Ok(Box::new(passgate_backend_fake::FakeDaemonVerifier))
}

#[cfg(all(feature = "insecure-dev", feature = "production"))]
compile_error!("`insecure-dev` and `production` must not be enabled together (D7)");

/// INV-8: only a daemon signed by this team with the daemon's identifier is
/// accepted. The team id is compiled in.
#[cfg(all(not(feature = "insecure-dev"), feature = "production", target_os = "macos"))]
#[allow(clippy::unnecessary_wraps)] // same signature on every platform
fn verifier() -> Result<Box<dyn DaemonVerifier>, Failure> {
    const TEAM_ID: &str =
        env!("PASSGATE_TEAM_ID", "build with PASSGATE_TEAM_ID=<team id> (packaging/macos/build-app.sh)");
    Ok(Box::new(passgate_backend_macos::MacDaemonVerifier::new(TEAM_ID)))
}

#[cfg(not(any(feature = "insecure-dev", all(feature = "production", target_os = "macos"))))]
fn verifier() -> Result<Box<dyn DaemonVerifier>, Failure> {
    Err(Failure::not_genuine("this build has no daemon verifier for this platform"))
}

/// Sends `request` and returns the final response, handling progress,
/// login URLs and prompts on the way.
pub async fn call(socket: &Path, request: Request) -> Result<Response, Failure> {
    let timeout = if matches!(request, Request::Login) { LOGIN_TIMEOUT } else { REQUEST_TIMEOUT };
    tokio::time::timeout(timeout, call_inner(socket, request))
        .await
        .map_err(|_| Failure::unavailable("timed out waiting for the daemon"))?
}

async fn call_inner(socket: &Path, request: Request) -> Result<Response, Failure> {
    let mut stream = UnixStream::connect(socket).await.map_err(|e| {
        Failure::unavailable(format!("cannot reach pgated at {} ({e}); is it running?", socket.display()))
    })?;
    {
        let cred = stream.peer_cred().map_err(|e| Failure::not_genuine(format!("cannot read socket peer: {e}")))?;
        let peer = PeerInfo { fd: stream.as_fd(), pid: cred.pid(), uid: cred.uid() };
        verifier()?.verify(&peer).map_err(|e| Failure::not_genuine(e.to_string()))?;
    }
    write_frame(&mut stream, &ClientMsg::Request(request)).await.map_err(|e| Failure::unavailable(e.to_string()))?;
    loop {
        let msg: DaemonMsg = read_frame(&mut stream)
            .await
            .map_err(|e| Failure::unavailable(format!("daemon connection failed: {e}")))?;
        match msg {
            DaemonMsg::Response(r) => return Ok(r),
            DaemonMsg::Progress(p) => eprintln!("{p}"),
            DaemonMsg::OpenUrl(url) => {
                eprintln!("Open this URL in your browser to log in:\n\n  {url}\n");
                if cfg!(target_os = "macos") {
                    let _ = std::process::Command::new("/usr/bin/open").arg(&url).status();
                }
            }
            DaemonMsg::Prompt { kind, message } => {
                let answer = prompt_user(kind, &message)?;
                write_frame(&mut stream, &ClientMsg::PromptAnswer(answer))
                    .await
                    .map_err(|e| Failure::unavailable(e.to_string()))?;
            }
        }
    }
}

fn prompt_user(kind: PromptKind, message: &str) -> Result<SecretValue, Failure> {
    match kind {
        PromptKind::Secret | PromptKind::Totp => rpassword::prompt_password(format!("{message}: "))
            .map(SecretValue::new)
            .map_err(|e| Failure::error(format!("cannot read input: {e}"))),
        PromptKind::Text => {
            eprint!("{message}: ");
            let _ = std::io::stderr().flush();
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line).map_err(|e| Failure::error(e.to_string()))?;
            Ok(SecretValue::new(line.trim_end_matches(['\r', '\n']).to_owned()))
        }
    }
}
