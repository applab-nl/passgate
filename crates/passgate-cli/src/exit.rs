// SPDX-License-Identifier: GPL-3.0-or-later
//! Stable exit codes (documented in the README).

use passgate_proto::{ErrorCode, Response};

/// Success.
pub const OK: u8 = 0;
/// Generic error.
pub const ERROR: u8 = 1;
/// Usage error (clap).
pub const USAGE: u8 = 2;
/// Denied: not approved, cancelled, timed out, rate limited, disabled by policy.
pub const DENIED: u8 = 3;
/// Daemon not reachable.
pub const UNAVAILABLE: u8 = 4;
/// Daemon failed verification (INV-8).
pub const NOT_GENUINE: u8 = 5;
/// Vault, item or field not found.
pub const NOT_FOUND: u8 = 6;
/// Not logged in.
pub const NOT_LOGGED_IN: u8 = 7;
/// Request rejected as invalid.
pub const BAD_REQUEST: u8 = 8;

/// A failure with its exit code and message.
#[derive(Debug)]
pub struct Failure {
    /// Exit code.
    pub code: u8,
    /// Message for stderr; never contains secret values.
    pub message: String,
}

impl Failure {
    fn new(code: u8, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }

    /// Generic error.
    pub fn error(m: impl Into<String>) -> Self {
        Self::new(ERROR, m)
    }

    /// Daemon unreachable.
    pub fn unavailable(m: impl Into<String>) -> Self {
        Self::new(UNAVAILABLE, m)
    }

    /// Daemon not genuine.
    pub fn not_genuine(m: impl Into<String>) -> Self {
        Self::new(NOT_GENUINE, format!("refusing to talk to the daemon: {}", m.into()))
    }

    /// Usage error: the command cannot run like this.
    pub fn usage(m: impl Into<String>) -> Self {
        Self::new(USAGE, m)
    }

    /// Invalid input.
    pub fn bad_request(m: impl Into<String>) -> Self {
        Self::new(BAD_REQUEST, m)
    }

    /// Unexpected response.
    pub fn unexpected(r: &Response) -> Self {
        Self::error(format!("unexpected response from daemon: {}", short_name(r)))
    }

    /// Maps an error response.
    pub fn from_response(code: ErrorCode, message: String) -> Self {
        let c = match code {
            ErrorCode::Denied => DENIED,
            ErrorCode::NotFound => NOT_FOUND,
            ErrorCode::NotLoggedIn => NOT_LOGGED_IN,
            ErrorCode::BadRequest => BAD_REQUEST,
            ErrorCode::Internal => ERROR,
        };
        Self::new(c, message)
    }
}

fn short_name(r: &Response) -> &'static str {
    match r {
        Response::Ok => "Ok",
        Response::Status(_) => "Status",
        Response::Policy(_) => "Policy",
        Response::Vaults(_) => "Vaults",
        Response::Items(_) => "Items",
        Response::Value(_) => "Value",
        Response::Fields(_) => "Fields",
        Response::Resolved(_) => "Resolved",
        Response::Audit(_) => "Audit",
        Response::Created { .. } => "Created",
        Response::Error { .. } => "Error",
    }
}
