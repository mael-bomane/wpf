//! Userspace enrichment:
//!   * `proc` — map PID → process name via /proc when the kernel event has
//!             already been overwritten (short-lived procs).
//!   * `dns`  — a best-effort reverse-lookup cache. DNS in the kernel is
//!             not a thing; we correlate remote IPs with recent resolver
//!             replies via the system resolver.
//!
//! Both modules are deliberately fault-tolerant: every failure degrades the
//! UI rather than crashing the daemon.

pub mod dns;
pub mod proc;
