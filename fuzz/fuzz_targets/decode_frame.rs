// SPDX-License-Identifier: GPL-3.0-or-later
//! INV-13: the daemon-side and client-side decoders never panic on arbitrary input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use passgate_proto::{ClientMsg, DaemonMsg, decode};

fuzz_target!(|data: &[u8]| {
    let _ = decode::<ClientMsg>(data);
    let _ = decode::<DaemonMsg>(data);
});
