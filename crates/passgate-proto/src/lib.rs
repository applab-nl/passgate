// SPDX-License-Identifier: GPL-3.0-or-later
//! IPC protocol between `pgate` and `pgated` (section 6.4, INV-13).
//!
//! * One request per connection.
//! * Frame = 4-byte big-endian length + CBOR payload, at most [`MAX_FRAME_LEN`].
//! * Every frame carries [`PROTOCOL_VERSION`]; decoding is strict: unknown
//!   fields, unknown variants, trailing bytes and wrong versions are errors.
//! * Secret values travel as [`SecretValue`], which never prints its content
//!   and zeroizes on drop.

pub mod codec;
pub mod messages;
pub mod paths;
pub mod secret;

pub use codec::{FrameError, decode, encode, read_frame, write_frame};
pub use messages::*;
pub use secret::SecretValue;

/// Protocol version spoken by this build.
pub const PROTOCOL_VERSION: u16 = 2;
/// Maximum payload size of one frame (1 MiB).
pub const MAX_FRAME_LEN: usize = 1 << 20;
