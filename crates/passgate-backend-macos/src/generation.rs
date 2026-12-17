// SPDX-License-Identifier: GPL-3.0-or-later
//! The policy generation (INV-10, ADR 0013): an 8-byte big-endian counter
//! in a generic-password item of the data-protection keychain, in the
//! daemon's access group. Only binaries signed by the Passgate team with
//! that entitlement can read or write it (INV-3), so a same-user process
//! cannot roll it back together with an old policy file. The item has no
//! access control beyond the access group: reading it never prompts.

use std::ptr;

use objc2_core_foundation::{CFData, CFDictionary, CFRetained, CFString, CFType};
use objc2_security::{SecItemAdd, SecItemCopyMatching, SecItemDelete, SecItemUpdate};
use passgate_backend_api::KeyError;

use crate::MacBackend;
use crate::ffi::{self, ERR_SEC_ITEM_NOT_FOUND, ERR_SEC_SUCCESS, cf};
use crate::keyguard::status_error;

/// Account name of the item (the service comes from the config).
const ACCOUNT: &str = "policy";

/// Decodes the item's data. Anything but exactly 8 bytes is corrupt.
pub(crate) fn decode(bytes: &[u8]) -> Result<u64, KeyError> {
    <[u8; 8]>::try_from(bytes).map(u64::from_be_bytes).map_err(|_| KeyError::Corrupt)
}

impl MacBackend {
    /// Runs `f` with the attributes identifying the item.
    fn with_item_query<R>(&self, extra: &[(&CFType, &CFType)], f: impl FnOnce(&CFDictionary) -> R) -> R {
        let c = ffi::sec();
        let service = CFString::from_str(&self.config.generation_service);
        let account = CFString::from_str(ACCOUNT);
        let group = CFString::from_str(&self.config.access_group);
        let mut pairs: Vec<(&CFType, &CFType)> = vec![
            (cf(c.class), cf(c.class_generic_password)),
            (cf(c.service), cf(&*service)),
            (cf(c.account), cf(&*account)),
            (cf(c.access_group), cf(&*group)),
            (cf(c.data_protection), ffi::cf_true()),
        ];
        pairs.extend_from_slice(extra);
        let query = ffi::dict(&pairs);
        f(query.as_opaque())
    }

    pub(crate) fn read_generation(&self) -> Result<Option<u64>, KeyError> {
        let c = ffi::sec();
        let mut out: *const CFType = ptr::null();
        let st = self.with_item_query(
            &[(cf(c.return_data), ffi::cf_true()), (cf(c.match_limit), cf(c.match_limit_one))],
            |query| {
                #[allow(unsafe_code)]
                // SAFETY: valid query dictionary and out pointer.
                unsafe {
                    SecItemCopyMatching(query, &raw mut out)
                }
            },
        );
        match st {
            ERR_SEC_SUCCESS => {}
            ERR_SEC_ITEM_NOT_FOUND => return Ok(None),
            st => return Err(status_error("read policy generation", st)),
        }
        let out = ptr::NonNull::new(out.cast_mut()).ok_or_else(|| KeyError::Backend("no data returned".into()))?;
        #[allow(unsafe_code)]
        // SAFETY: "Copy" function, +1 retain count taken over exactly once.
        let item: CFRetained<CFType> = unsafe { CFRetained::from_raw(out) };
        let data = item.downcast::<CFData>().map_err(|_| KeyError::Corrupt)?;
        decode(&data.to_vec()).map(Some)
    }

    pub(crate) fn write_generation(&self, generation: u64) -> Result<(), KeyError> {
        let c = ffi::sec();
        let data = CFData::from_bytes(&generation.to_be_bytes());
        let update = ffi::dict(&[(cf(c.value_data), cf(&*data))]);
        let st = self.with_item_query(&[], |query| {
            #[allow(unsafe_code)]
            // SAFETY: valid query and attribute dictionaries.
            unsafe {
                SecItemUpdate(query, update.as_opaque())
            }
        });
        let st = if st == ERR_SEC_ITEM_NOT_FOUND {
            self.with_item_query(
                &[(cf(c.value_data), cf(&*data)), (cf(c.accessible), cf(c.accessible_this_device))],
                |attrs| {
                    #[allow(unsafe_code)]
                    // SAFETY: valid attribute dictionary; no result requested.
                    unsafe {
                        SecItemAdd(attrs, ptr::null_mut())
                    }
                },
            )
        } else {
            st
        };
        match st {
            ERR_SEC_SUCCESS => Ok(()),
            st => Err(status_error("store policy generation", st)),
        }
    }

    /// Deletes the item. Missing is not an error.
    pub(crate) fn delete_generation(&self) -> Result<(), KeyError> {
        let st = self.with_item_query(&[], |query| {
            #[allow(unsafe_code)]
            // SAFETY: valid query dictionary.
            unsafe {
                SecItemDelete(query)
            }
        });
        match st {
            ERR_SEC_SUCCESS | ERR_SEC_ITEM_NOT_FOUND => Ok(()),
            st => Err(status_error("delete policy generation", st)),
        }
    }
}
