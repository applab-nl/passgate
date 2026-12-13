// SPDX-License-Identifier: GPL-3.0-or-later
//! Length-prefixed CBOR framing with strict decoding (INV-13).

use std::io::Cursor;

use serde::Serialize;
use serde::de::DeserializeOwned;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::messages::Envelope;
use crate::{MAX_FRAME_LEN, PROTOCOL_VERSION};

/// Why a frame was rejected. The connection must be closed on any of them.
#[derive(Debug, Error)]
pub enum FrameError {
    /// Length prefix above [`MAX_FRAME_LEN`].
    #[error("frame too large ({0} bytes)")]
    TooLarge(usize),
    /// Peer speaks another protocol version.
    #[error("unsupported protocol version {0}")]
    WrongVersion(u16),
    /// Payload is not a valid message (unknown fields, wrong types,
    /// trailing bytes, ...).
    #[error("malformed message")]
    Malformed,
    /// I/O error or connection closed mid-frame.
    #[error("connection error: {0}")]
    Io(#[from] std::io::Error),
}

/// Encodes a message in an envelope (without length prefix).
pub fn encode<T: Serialize>(msg: &T) -> Result<Vec<u8>, FrameError> {
    let mut out = Vec::new();
    ciborium::into_writer(&Envelope { v: PROTOCOL_VERSION, msg }, &mut out).map_err(|_| FrameError::Malformed)?;
    if out.len() > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(out.len()));
    }
    Ok(out)
}

/// Decodes a payload strictly: version checked first, unknown fields and
/// trailing bytes rejected.
pub fn decode<T: DeserializeOwned>(payload: &[u8]) -> Result<T, FrameError> {
    if payload.len() > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(payload.len()));
    }
    let mut cur = Cursor::new(payload);
    let env: Envelope<ciborium::Value> = ciborium::from_reader(&mut cur).map_err(|_| FrameError::Malformed)?;
    if usize::try_from(cur.position()).ok() != Some(payload.len()) {
        return Err(FrameError::Malformed);
    }
    if env.v != PROTOCOL_VERSION {
        return Err(FrameError::WrongVersion(env.v));
    }
    env.msg.deserialized().map_err(|_| FrameError::Malformed)
}

/// Writes one length-prefixed frame.
pub async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, msg: &T) -> Result<(), FrameError> {
    let payload = encode(msg)?;
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::TooLarge(payload.len()))?;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(&payload).await?;
    w.flush().await?;
    Ok(())
}

/// Reads one length-prefixed frame. Rejects oversize lengths before reading
/// the payload. Callers wrap this in a timeout.
pub async fn read_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(r: &mut R) -> Result<T, FrameError> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(len));
    }
    let mut payload = zeroize::Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut payload).await?;
    decode(&payload)
}

#[cfg(test)]
mod tests;
