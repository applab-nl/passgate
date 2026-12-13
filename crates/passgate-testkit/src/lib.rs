// SPDX-License-Identifier: GPL-3.0-or-later
//! Test support shared by all crates. Not for production use.

pub mod canary;
pub mod contract;
pub mod fake_vault;

pub use canary::{CANARIES, assert_no_canary};
pub use fake_vault::FakeVault;
