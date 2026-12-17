// SPDX-License-Identifier: GPL-3.0-or-later
//! The macOS system sounds offered for the approval prompt sound.

use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A built-in macOS alert sound from `/System/Library/Sounds`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SystemSound {
    /// `Basso`.
    Basso,
    /// `Blow`.
    Blow,
    /// `Bottle`.
    Bottle,
    /// `Frog`.
    Frog,
    /// `Funk`.
    Funk,
    /// `Glass`.
    Glass,
    /// `Hero`.
    Hero,
    /// `Morse`.
    Morse,
    /// `Ping`.
    Ping,
    /// `Pop`.
    Pop,
    /// `Purr`.
    Purr,
    /// `Sosumi`.
    Sosumi,
    /// `Submarine`.
    Submarine,
    /// `Tink`.
    Tink,
}

/// A sound name that is not one of the built-in sounds.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("unknown sound; valid sounds: {}", SystemSound::names())]
pub struct UnknownSound;

impl SystemSound {
    /// Every sound, in alphabetical order.
    pub const ALL: [SystemSound; 14] = [
        Self::Basso,
        Self::Blow,
        Self::Bottle,
        Self::Frog,
        Self::Funk,
        Self::Glass,
        Self::Hero,
        Self::Morse,
        Self::Ping,
        Self::Pop,
        Self::Purr,
        Self::Sosumi,
        Self::Submarine,
        Self::Tink,
    ];

    /// The capitalized sound name, e.g. `"Glass"`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Basso => "Basso",
            Self::Blow => "Blow",
            Self::Bottle => "Bottle",
            Self::Frog => "Frog",
            Self::Funk => "Funk",
            Self::Glass => "Glass",
            Self::Hero => "Hero",
            Self::Morse => "Morse",
            Self::Ping => "Ping",
            Self::Pop => "Pop",
            Self::Purr => "Purr",
            Self::Sosumi => "Sosumi",
            Self::Submarine => "Submarine",
            Self::Tink => "Tink",
        }
    }

    /// Absolute path of the sound file.
    pub fn path(self) -> &'static str {
        match self {
            Self::Basso => "/System/Library/Sounds/Basso.aiff",
            Self::Blow => "/System/Library/Sounds/Blow.aiff",
            Self::Bottle => "/System/Library/Sounds/Bottle.aiff",
            Self::Frog => "/System/Library/Sounds/Frog.aiff",
            Self::Funk => "/System/Library/Sounds/Funk.aiff",
            Self::Glass => "/System/Library/Sounds/Glass.aiff",
            Self::Hero => "/System/Library/Sounds/Hero.aiff",
            Self::Morse => "/System/Library/Sounds/Morse.aiff",
            Self::Ping => "/System/Library/Sounds/Ping.aiff",
            Self::Pop => "/System/Library/Sounds/Pop.aiff",
            Self::Purr => "/System/Library/Sounds/Purr.aiff",
            Self::Sosumi => "/System/Library/Sounds/Sosumi.aiff",
            Self::Submarine => "/System/Library/Sounds/Submarine.aiff",
            Self::Tink => "/System/Library/Sounds/Tink.aiff",
        }
    }

    fn names() -> String {
        Self::ALL.map(Self::name).join(", ")
    }
}

impl FromStr for SystemSound {
    type Err = UnknownSound;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL.into_iter().find(|v| v.name().eq_ignore_ascii_case(s)).ok_or(UnknownSound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sound_names_parse_case_insensitively() {
        assert_eq!("glass".parse::<SystemSound>().unwrap(), SystemSound::Glass);
        assert_eq!("SUBMARINE".parse::<SystemSound>().unwrap(), SystemSound::Submarine);
        assert!("off".parse::<SystemSound>().is_err());
        assert_eq!(SystemSound::ALL.len(), 14);
        assert_eq!(SystemSound::Tink.path(), "/System/Library/Sounds/Tink.aiff");
    }

    #[test]
    fn every_sound_round_trips_name_and_path() {
        for s in SystemSound::ALL {
            assert_eq!(s.name().parse::<SystemSound>().unwrap(), s);
            assert_eq!(s.path(), format!("/System/Library/Sounds/{}.aiff", s.name()));
        }
    }
}
