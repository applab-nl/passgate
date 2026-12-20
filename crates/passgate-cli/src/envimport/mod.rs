// SPDX-License-Identifier: GPL-3.0-or-later
//! `pgate env import`: move plain-text env file values into a Passgate item.

// Task 8 wires this up and removes the allow.
#![allow(dead_code)]

pub mod classify;
pub mod document;
pub mod write;
