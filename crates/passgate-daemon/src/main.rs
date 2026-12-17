// SPDX-License-Identifier: GPL-3.0-or-later
//! `pgated` entry point: backend selection, socket setup, serve.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, bail};
use clap::Parser;
#[cfg(any(feature = "insecure-dev", all(feature = "production", target_os = "macos")))]
use passgate_daemon::clock::SystemClock;
use passgate_daemon::{Components, Daemon, default_state_dir, store::ensure_private_dir};
use passgate_domain::naming;
use tokio::net::{UnixListener, UnixStream};
use tracing::{info, warn};

#[derive(Parser)]
#[command(name = naming::DAEMON_BINARY, version, about = naming::TAGLINE)]
struct Args {
    /// State directory (default: ~/Library/Application Support/Passgate).
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Socket path (default: <state dir>/pgated.sock).
    #[arg(long)]
    socket: Option<PathBuf>,
    /// INSECURE: serve an in-memory vault with test data (insecure-dev only).
    #[cfg(feature = "insecure-dev")]
    #[arg(long)]
    fake_vault: bool,
    /// Register the background agent with macOS (Login Items) and exit.
    #[cfg(all(feature = "production", target_os = "macos"))]
    #[arg(long, conflicts_with_all = ["unregister", "agent_status"])]
    register: bool,
    /// Unregister the background agent and exit.
    #[cfg(all(feature = "production", target_os = "macos"))]
    #[arg(long, conflicts_with = "agent_status")]
    unregister: bool,
    /// Print the background agent's registration status and exit.
    #[cfg(all(feature = "production", target_os = "macos"))]
    #[arg(long)]
    agent_status: bool,
}

/// Handles `--register`/`--unregister`/`--agent-status`; `true` if one ran.
#[cfg(all(feature = "production", target_os = "macos"))]
fn agent_command(args: &Args) -> anyhow::Result<bool> {
    use passgate_backend_macos::{AgentStatus, agent_status, register_agent, unregister_agent};
    if args.register {
        let status = register_agent().map_err(anyhow::Error::msg)?;
        println!("background agent: {status}");
        if status == AgentStatus::NotFound {
            bail!("run this as /Applications/Passgate.app/Contents/MacOS/pgated");
        }
    } else if args.unregister {
        unregister_agent().map_err(anyhow::Error::msg)?;
        println!("background agent: unregistered");
    } else if args.agent_status {
        println!("background agent: {}", agent_status());
    } else {
        return Ok(false);
    }
    Ok(true)
}

#[cfg(not(all(feature = "production", target_os = "macos")))]
#[allow(clippy::unnecessary_wraps)]
fn agent_command(_args: &Args) -> anyhow::Result<bool> {
    Ok(false)
}

#[cfg(feature = "insecure-dev")]
fn components(args: &Args, state_dir: &std::path::Path) -> anyhow::Result<Components> {
    use passgate_backend_api::KeyCell;
    use passgate_backend_fake::{FakeBackend, FakePeerIdentifier};

    eprintln!("WARNING: pgated built with `insecure-dev`: the FAKE backend protects NOTHING.");
    eprintln!("WARNING: never use this build with real secrets.");
    if !args.fake_vault {
        bail!("insecure-dev builds only support --fake-vault for now");
    }
    let backend = Arc::new(FakeBackend::new(&state_dir.join("fake"))?);
    let key_cell = KeyCell::new();
    // The fake vault needs an enrolled key so approvals can unwrap it.
    // Like a login would, it also stores the default policy under that key.
    if !passgate_backend_api::KeyGuard::is_enrolled(&*backend) {
        let key = passgate_backend_api::KeyGuard::enroll(&*backend)?;
        passgate_daemon::policy_store::PolicyStore::new(state_dir).commit(
            &*backend,
            &key,
            &passgate_domain::Policy::default(),
        )?;
    }
    Ok(Components {
        approval: backend.clone(),
        keys: backend,
        peers: Arc::new(FakePeerIdentifier::system()),
        vault: Arc::new(passgate_testkit::FakeVault::seeded(key_cell.clone())),
        key_cell,
        clock: Arc::new(SystemClock::default()),
        sound: Arc::new(passgate_daemon::NoSound),
    })
}

#[cfg(all(feature = "insecure-dev", feature = "production"))]
compile_error!("`insecure-dev` and `production` must not be enabled together (D7)");

/// The Apple team that signs the daemon; compiled in, never configurable at
/// runtime (an attacker could otherwise point it at their own team).
#[cfg(all(not(feature = "insecure-dev"), feature = "production", target_os = "macos"))]
const TEAM_ID: &str = env!("PASSGATE_TEAM_ID", "build with PASSGATE_TEAM_ID=<team id> (packaging/macos/build-app.sh)");

#[cfg(all(not(feature = "insecure-dev"), feature = "production", target_os = "macos"))]
fn components(_args: &Args, state_dir: &std::path::Path) -> anyhow::Result<Components> {
    use passgate_backend_api::KeyCell;
    use passgate_backend_macos::{MacBackend, MacConfig, MacPeerIdentifier, verify_own_signature};

    // INV-3: refuse to run unless this binary is the genuine signed daemon.
    verify_own_signature(TEAM_ID).map_err(|e| anyhow::anyhow!("pgated is not correctly signed: {e}"))?;
    let backend = Arc::new(MacBackend::new(MacConfig::new(TEAM_ID, state_dir.to_path_buf())));
    let key_cell = KeyCell::new();
    let vault = passgate_proton::ProtonVault::new(state_dir.join("proton"), key_cell.clone());
    Ok(Components {
        approval: backend.clone(),
        keys: backend,
        peers: Arc::new(MacPeerIdentifier::new()),
        vault: Arc::new(vault),
        key_cell,
        clock: Arc::new(SystemClock::default()),
        sound: Arc::new(passgate_daemon::AfplayPlayer),
    })
}

#[cfg(not(any(feature = "insecure-dev", all(feature = "production", target_os = "macos"))))]
fn components(_args: &Args, _state_dir: &std::path::Path) -> anyhow::Result<Components> {
    bail!("no production backend is available for this platform in this build")
}

async fn bind(socket: &std::path::Path) -> anyhow::Result<UnixListener> {
    if socket.exists() {
        if UnixStream::connect(socket).await.is_ok() {
            bail!("another pgated is already listening on {}", socket.display());
        }
        std::fs::remove_file(socket).context("removing stale socket")?;
    }
    let listener = UnixListener::bind(socket).with_context(|| format!("binding {}", socket.display()))?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_env("PASSGATE_LOG").unwrap_or_else(|_| "info".into()))
        .init();
    let args = Args::parse();
    if agent_command(&args)? {
        return Ok(());
    }
    let state_dir = args.state_dir.clone().or_else(default_state_dir).context("cannot determine state directory")?;
    ensure_private_dir(&state_dir)?;
    let socket = args.socket.clone().unwrap_or_else(|| state_dir.join(naming::SOCKET_FILE_NAME));
    let c = components(&args, &state_dir)?;
    let daemon = Arc::new(Daemon::new(c, &state_dir, cfg!(feature = "insecure-dev"))?);
    let listener = bind(&socket).await?;
    if cfg!(feature = "insecure-dev") {
        warn!("INSECURE development daemon listening on {}", socket.display());
    } else {
        info!("listening on {}", socket.display());
    }
    daemon.serve(listener).await
}
