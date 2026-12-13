// SPDX-License-Identifier: GPL-3.0-or-later
//! The reference parser never panics, and accepted references round-trip.
#![no_main]

use libfuzzer_sys::fuzz_target;
use passgate_domain::ItemRef;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(r) = ItemRef::parse(s) {
            assert_eq!(ItemRef::parse(&r.to_string()).as_ref(), Ok(&r));
        }
        let _ = ItemRef::find_placeholders(s);
    }
});
