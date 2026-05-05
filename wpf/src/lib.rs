//! wpf — library root.
//!
//! The binary in `bin/wpf` is a thin wrapper around this crate; keeping the
//! logic here makes it easy to add integration tests and secondary
//! entrypoints without duplicating code.

pub mod bus;
pub mod cli;
pub mod config;
pub mod ebpf;
pub mod enrich;
pub mod error;
pub mod persist;
pub mod rules;
pub mod store;
pub mod tui;
