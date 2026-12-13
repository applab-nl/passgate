// SPDX-License-Identifier: GPL-3.0-or-later
//! A secret string on the wire (INV-9).

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

/// A secret value: no `Debug`/`Display` in clear, zeroized on drop, not
/// `Clone`. Read it with [`SecretValue::expose`] only where it is written to
/// its final destination (stdout, child environment, output file, upstream).
///
/// Note: the CBOR decoder may allocate transient buffers that are not
/// zeroized; the long-lived copy is.
pub struct SecretValue(Zeroizing<String>);

impl SecretValue {
    /// Wraps a value.
    pub fn new(s: String) -> Self {
        Self(Zeroizing::new(s))
    }

    /// The secret, for writing it to its destination.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([redacted])")
    }
}

impl PartialEq for SecretValue {
    fn eq(&self, other: &Self) -> bool {
        // Not constant time; only used in tests and never on attacker input
        // against a stored secret.
        self.0.as_str() == other.0.as_str()
    }
}

impl Serialize for SecretValue {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Self::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inv9_debug_redacts() {
        let s = SecretValue::new("hunter2".into());
        assert_eq!(format!("{s:?}"), "SecretValue([redacted])");
        assert_eq!(s.expose(), "hunter2");
    }
}
