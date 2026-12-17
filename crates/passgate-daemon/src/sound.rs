// SPDX-License-Identifier: GPL-3.0-or-later
//! The optional sound played while a Touch ID prompt waits for the user.
//!
//! The sound is a notification only: it never influences an access
//! decision, and a sound that cannot be played is logged and ignored
//! (INV-11 is unaffected). It stops when the prompt ends, however it ends.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use passgate_domain::SystemSound;

/// Plays a system sound.
///
/// Implementations must not block for long (they are called from the async
/// runtime) and must never fail: a sound that cannot be played is logged
/// and reported as [`SoundGuard::none`].
pub trait SoundPlayer: Send + Sync {
    /// Starts playing `sound`; it stops at the latest when the returned
    /// guard is dropped.
    fn play(&self, sound: SystemSound) -> SoundGuard;
}

/// Stops a playing sound when dropped.
#[must_use = "dropping the guard stops the sound"]
pub struct SoundGuard(Option<Box<dyn FnOnce() + Send + 'static>>);

impl SoundGuard {
    /// A guard with nothing to stop.
    pub fn none() -> Self {
        Self(None)
    }

    /// A guard that runs `f` (which stops the sound) when dropped.
    pub fn on_drop(f: impl FnOnce() + Send + 'static) -> Self {
        Self(Some(Box::new(f)))
    }
}

impl Drop for SoundGuard {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

/// Plays sounds with `/usr/bin/afplay` (absolute path, no shell, no
/// arguments other than the fixed system sound path).
#[cfg(target_os = "macos")]
pub struct AfplayPlayer;

#[cfg(target_os = "macos")]
impl SoundPlayer for AfplayPlayer {
    fn play(&self, sound: SystemSound) -> SoundGuard {
        use std::process::{Command, Stdio};

        let spawned = Command::new("/usr/bin/afplay")
            .arg(sound.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        match spawned {
            Ok(mut child) => SoundGuard::on_drop(move || {
                // Killing an afplay that already finished is harmless; the
                // wait reaps it either way and returns at once.
                if let Err(e) = child.kill() {
                    tracing::debug!("stopping the prompt sound: {e}");
                }
                if let Err(e) = child.wait() {
                    tracing::debug!("reaping the prompt sound player: {e}");
                }
            }),
            Err(e) => {
                tracing::warn!("cannot play the prompt sound: {e}");
                SoundGuard::none()
            }
        }
    }
}

/// Plays nothing (builds without a sound player, insecure-dev builds).
pub struct NoSound;

impl SoundPlayer for NoSound {
    fn play(&self, _sound: SystemSound) -> SoundGuard {
        SoundGuard::none()
    }
}

/// Records plays instead of making noise (tests).
#[cfg(any(test, feature = "insecure-dev"))]
#[derive(Clone, Default)]
pub struct RecordingPlayer {
    plays: Arc<std::sync::atomic::AtomicUsize>,
    active: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(any(test, feature = "insecure-dev"))]
impl RecordingPlayer {
    /// Sounds started so far.
    pub fn plays(&self) -> usize {
        self.plays.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Sounds whose guard is still alive (still "playing").
    pub fn active(&self) -> usize {
        self.active.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(any(test, feature = "insecure-dev"))]
impl SoundPlayer for RecordingPlayer {
    fn play(&self, _sound: SystemSound) -> SoundGuard {
        use std::sync::atomic::Ordering;
        self.plays.fetch_add(1, Ordering::SeqCst);
        self.active.fetch_add(1, Ordering::SeqCst);
        let active = Arc::clone(&self.active);
        SoundGuard::on_drop(move || {
            active.fetch_sub(1, Ordering::SeqCst);
        })
    }
}

/// The sound currently playing, shared by the repeat task and the
/// [`AlertTask`] so that dropping the latter stops it synchronously.
#[derive(Default)]
struct Playing {
    stopped: bool,
    guard: Option<SoundGuard>,
}

/// Plays `sound` now and, with `repeat`, again every `repeat` until the
/// returned [`AlertTask`] is dropped. Dropping it stops the sound at once.
pub(crate) fn start_alert(player: Arc<dyn SoundPlayer>, sound: SystemSound, repeat: Option<Duration>) -> AlertTask {
    // The first play is synchronous: a prompt answered at once still
    // sounded, and a stop can never race ahead of it.
    let playing = Arc::new(Mutex::new(Playing { stopped: false, guard: Some(player.play(sound)) }));
    let task = repeat.map(|every| {
        let playing = Arc::clone(&playing);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                let previous = {
                    let mut p = playing.lock().unwrap_or_else(PoisonError::into_inner);
                    if p.stopped {
                        return;
                    }
                    // Played under the lock so a concurrent stop either
                    // happens first (and nothing plays) or sees this guard.
                    p.guard.replace(player.play(sound))
                };
                drop(previous);
            }
        })
    });
    AlertTask { playing, task }
}

/// A running prompt sound; dropping it stops the sound and any repeats.
pub(crate) struct AlertTask {
    playing: Arc<Mutex<Playing>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for AlertTask {
    fn drop(&mut self) {
        if let Some(t) = &self.task {
            t.abort();
        }
        let guard = {
            let mut p = self.playing.lock().unwrap_or_else(PoisonError::into_inner);
            p.stopped = true;
            p.guard.take()
        };
        drop(guard);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_runs_its_stop_once_on_drop() {
        let player = RecordingPlayer::default();
        let guard = player.play(SystemSound::Glass);
        assert_eq!((player.plays(), player.active()), (1, 1));
        drop(guard);
        assert_eq!((player.plays(), player.active()), (1, 0));
        drop(SoundGuard::none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sound_without_repeat_plays_once_until_dropped() {
        let player = RecordingPlayer::default();
        let alert = start_alert(Arc::new(player.clone()), SystemSound::Glass, None);
        assert_eq!((player.plays(), player.active()), (1, 1));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(player.plays(), 1);
        drop(alert);
        assert_eq!(player.active(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sound_repeats_until_timeout_then_stops() {
        let player = RecordingPlayer::default();
        let alert = start_alert(Arc::new(player.clone()), SystemSound::Glass, Some(Duration::from_millis(50)));
        tokio::time::sleep(Duration::from_millis(180)).await;
        drop(alert);
        // Synchronous stop: nothing is playing the moment the alert is gone.
        assert_eq!(player.active(), 0);
        let plays = player.plays();
        // 1 at start plus one per 50 ms tick; a loaded machine may run a
        // tick late, never early.
        assert!((2..=4).contains(&plays), "plays = {plays}");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(player.plays(), plays, "no replay after the stop");
        assert_eq!(player.active(), 0);
    }
}
