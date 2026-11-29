//! Standalone compilation boundary proving the exact network sources need no std.
#![no_std]
#![forbid(unsafe_code)]
#[path = "mod.rs"]
pub mod network;
