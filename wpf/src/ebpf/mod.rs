//! eBPF integration (userspace side).
//!
//! The real eBPF loader lives in `loader` (gated on the `ebpf` feature and on
//! Linux). Loader failure is fatal — there is no synthetic fallback.

#[cfg(all(feature = "ebpf", target_os = "linux"))]
pub mod loader;

#[cfg(all(feature = "ebpf", target_os = "linux"))]
pub mod enforcer_ebpf;

use std::sync::Arc;

#[cfg(all(feature = "ebpf", target_os = "linux"))]
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{bus::EventTx, error::Result, rules::enforcer::Enforcer, store::Store};

#[cfg(not(all(feature = "ebpf", target_os = "linux")))]
use crate::error::Error;

pub enum EventSource {
    #[cfg(all(feature = "ebpf", target_os = "linux"))]
    Ebpf(loader::Handle),
}

impl EventSource {
    pub fn abort(self) {
        match self {
            #[cfg(all(feature = "ebpf", target_os = "linux"))]
            Self::Ebpf(h) => h.abort(),
        }
    }
}

/// Start the real eBPF pipeline. Errors propagate — caller must surface them.
#[cfg_attr(
    not(all(feature = "ebpf", target_os = "linux")),
    allow(unused_variables)
)]
pub async fn spawn(
    tx: EventTx,
    store: Store,
    cgroup: std::path::PathBuf,
) -> Result<(EventSource, Arc<dyn Enforcer>)> {
    #[cfg(all(feature = "ebpf", target_os = "linux"))]
    {
        let (handle, enforcer) = loader::try_load(tx, store, &cgroup).await?;
        return Ok((EventSource::Ebpf(handle), enforcer));
    }

    #[cfg(not(all(feature = "ebpf", target_os = "linux")))]
    {
        Err(Error::Ebpf(
            "eBPF support not compiled in (requires `ebpf` feature on Linux)".into(),
        ))
    }
}

#[cfg(all(feature = "ebpf", target_os = "linux"))]
pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
