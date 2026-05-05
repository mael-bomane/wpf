//! Real eBPF loader (Linux only).
//!
//! Flow:
//!   1. Bump the memlock rlimit so the verifier is happy on older kernels.
//!   2. Load the compiled BPF object (embedded or from disk).
//!   3. Attach:
//!        * kprobes on tcp_{v4,v6}_connect, tcp_close, udp{,v6}_sendmsg
//!        * tracepoint on sock/inet_sock_set_state
//!        * cgroup_sock_addr programs on the configured cgroup v2 path
//!   4. Spawn an async reader that drains the `WPF_EVENTS` ring buffer,
//!      decodes `Event` records, enriches with /proc, and forwards to `EventTx`.
//!
//! The loader tolerates partial failure on individual attach points (e.g.
//! kernel built without UDP tracepoints): those are logged and skipped.
//! Failure to read or load the BPF object, or to take the required maps,
//! is fatal — there is no fallback event source.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    sync::Arc,
};

use aya::{
    maps::{HashMap as AyaHash, MapData, RingBuf},
    programs::{CgroupAttachMode, CgroupSockAddr, KProbe, TracePoint},
    Ebpf,
};
use tokio::{io::unix::AsyncFd, task::JoinHandle};
use wpf_common::{map_names, BlockKeyV4, BlockKeyV6, BlockValue, Direction, Event, EventKind, Protocol};

use crate::{
    bus::{ConnEvent, ConnKey, ConnSnapshot, EventTx},
    ebpf::enforcer_ebpf::EbpfEnforcer,
    error::{Error, Result},
    rules::enforcer::Enforcer,
    store::Store,
};

pub struct Handle {
    _bpf: Ebpf,
    reader: JoinHandle<()>,
}

impl Handle {
    pub fn abort(self) {
        self.reader.abort();
        drop(self._bpf);
    }
}

pub async fn try_load(
    tx: EventTx,
    _store: Store,
    cgroup_path: &Path,
) -> Result<(Handle, Arc<dyn Enforcer>)> {
    // Best-effort rlimit bump — ignored on cgroup-memcg kernels (>=5.11).
    let _ = nix::sys::resource::setrlimit(
        nix::sys::resource::Resource::RLIMIT_MEMLOCK,
        u64::MAX,
        u64::MAX,
    );

    let obj_path = env!("WPF_EBPF_OBJ_PATH");
    let obj_bytes = std::fs::read(obj_path)
        .map_err(|e| Error::Ebpf(format!("reading eBPF object at {obj_path}: {e}")))?;
    let mut bpf = Ebpf::load(&obj_bytes).map_err(|e| Error::Ebpf(e.to_string()))?;

    if let Err(e) = aya_log::EbpfLogger::init(&mut bpf) {
        tracing::debug!("ebpf logger disabled: {e}");
    }

    let mut attached = 0usize;
    attached += attach_kprobe(&mut bpf, "tcp_v4_connect") as usize;
    attached += attach_kprobe(&mut bpf, "tcp_v6_connect") as usize;
    attached += attach_kprobe(&mut bpf, "tcp_close") as usize;
    attached += attach_kprobe(&mut bpf, "udp_sendmsg") as usize;
    attached += attach_kprobe(&mut bpf, "udpv6_sendmsg") as usize;
    attached +=
        attach_tracepoint(&mut bpf, "inet_sock_set_state", "sock", "inet_sock_set_state") as usize;

    let cgroup_file = std::fs::File::open(cgroup_path)
        .map_err(|e| Error::Ebpf(format!("opening cgroup {}: {e}", cgroup_path.display())))?;

    attached += attach_cgroup_sock_addr(
        &mut bpf,
        "cg_connect4",
        &cgroup_file,
        CgroupAttachMode::Single,
    ) as usize;
    attached += attach_cgroup_sock_addr(
        &mut bpf,
        "cg_connect6",
        &cgroup_file,
        CgroupAttachMode::Single,
    ) as usize;

    if attached == 0 {
        return Err(Error::Ebpf(
            "no eBPF programs attached — check capabilities (cap_bpf, cap_net_admin, \
             cap_perfmon, cap_sys_admin) and kernel BPF support"
                .into(),
        ));
    }
    tracing::info!("eBPF: {attached} program(s) attached");

    let events: RingBuf<_> = bpf
        .take_map(map_names::EVENTS)
        .and_then(|m| RingBuf::try_from(m).ok())
        .ok_or_else(|| Error::Ebpf("events ringbuf missing".into()))?;

    let block_v4 = AyaHash::<MapData, BlockKeyV4, BlockValue>::try_from(
        bpf.take_map(map_names::BLOCK_V4)
            .ok_or_else(|| Error::Ebpf("block_v4 map missing".into()))?,
    )
    .map_err(|e: aya::maps::MapError| Error::Ebpf(e.to_string()))?;
    let block_v6 = AyaHash::<MapData, BlockKeyV6, BlockValue>::try_from(
        bpf.take_map(map_names::BLOCK_V6)
            .ok_or_else(|| Error::Ebpf("block_v6 map missing".into()))?,
    )
    .map_err(|e: aya::maps::MapError| Error::Ebpf(e.to_string()))?;

    let enforcer: Arc<dyn Enforcer> = Arc::new(EbpfEnforcer::new(block_v4, block_v6));

    let reader = tokio::spawn(read_events(events, tx));
    Ok((Handle { _bpf: bpf, reader }, enforcer))
}

fn attach_kprobe(bpf: &mut Ebpf, fn_name: &str) -> bool {
    let Some(prog) = bpf.program_mut(fn_name) else {
        tracing::warn!("program '{fn_name}' not present in object");
        return false;
    };
    let prog: &mut KProbe = match prog.try_into() {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(target = fn_name, "not a kprobe: {e}");
            return false;
        }
    };
    if let Err(e) = prog.load() {
        tracing::warn!(target = fn_name, "kprobe load failed: {e}");
        return false;
    }
    if let Err(e) = prog.attach(fn_name, 0) {
        tracing::warn!(target = fn_name, "kprobe attach failed: {e}");
        return false;
    }
    true
}

fn attach_tracepoint(bpf: &mut Ebpf, program: &str, category: &str, name: &str) -> bool {
    let Some(prog) = bpf.program_mut(program) else {
        tracing::warn!("tracepoint '{program}' not present");
        return false;
    };
    let prog: &mut TracePoint = match prog.try_into() {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!("not a tracepoint: {e}");
            return false;
        }
    };
    if let Err(e) = prog.load() {
        tracing::warn!("tracepoint load failed: {e}");
        return false;
    }
    if let Err(e) = prog.attach(category, name) {
        tracing::warn!("tracepoint attach failed: {e}");
        return false;
    }
    true
}

fn attach_cgroup_sock_addr(
    bpf: &mut Ebpf,
    program: &str,
    cgroup: &std::fs::File,
    mode: CgroupAttachMode,
) -> bool {
    let Some(prog) = bpf.program_mut(program) else {
        tracing::warn!("cgroup program '{program}' not present");
        return false;
    };
    let prog: &mut CgroupSockAddr = match prog.try_into() {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!("not a cgroup_sock_addr: {e}");
            return false;
        }
    };
    if let Err(e) = prog.load() {
        tracing::warn!("cgroup_sock_addr load failed: {e}");
        return false;
    }
    if let Err(e) = prog.attach(cgroup, mode) {
        tracing::warn!("cgroup attach failed: {e}");
        return false;
    }
    true
}

async fn read_events(rb: RingBuf<aya::maps::MapData>, tx: EventTx) {
    // RingBuf exposes a pollable fd; wrap for async wakeups.
    let mut async_fd = match AsyncFd::new(rb) {
        Ok(f) => f,
        Err(e) => {
            tracing::error!("ringbuf asyncfd: {e}");
            return;
        }
    };
    loop {
        let mut guard = match async_fd.readable_mut().await {
            Ok(g) => g,
            Err(e) => {
                tracing::error!("ringbuf wait: {e}");
                return;
            }
        };
        let rb = guard.get_inner_mut();
        while let Some(item) = rb.next() {
            if item.len() < Event::SIZE {
                continue;
            }
            // Safety: the kernel writes a packed `Event` of exactly `SIZE`.
            let ev: Event = match bytemuck::try_from_bytes::<Event>(&item[..Event::SIZE]) {
                Ok(e) => *e,
                Err(_) => continue,
            };
            if let Some(snap) = decode(ev) {
                let kind = EventKind::from_u8(ev.kind);
                let msg = match kind {
                    Some(EventKind::BlockedV4) | Some(EventKind::BlockedV6) => ConnEvent::Blocked(snap),
                    Some(EventKind::CloseV4) | Some(EventKind::CloseV6) => ConnEvent::Closed(snap.key),
                    _ => ConnEvent::Observed(snap),
                };
                let _ = tx.send(msg);
            }
        }
        guard.clear_ready();
    }
}

fn decode(ev: Event) -> Option<ConnSnapshot> {
    let kind = EventKind::from_u8(ev.kind)?;
    let v6 = kind.is_v6();
    let raddr = if v6 {
        IpAddr::V6(Ipv6Addr::from(ev.daddr))
    } else {
        IpAddr::V4(Ipv4Addr::from([ev.daddr[0], ev.daddr[1], ev.daddr[2], ev.daddr[3]]))
    };
    let laddr = if v6 {
        IpAddr::V6(Ipv6Addr::from(ev.saddr))
    } else {
        IpAddr::V4(Ipv4Addr::from([ev.saddr[0], ev.saddr[1], ev.saddr[2], ev.saddr[3]]))
    };
    let comm = {
        let end = ev.comm.iter().position(|b| *b == 0).unwrap_or(ev.comm.len());
        String::from_utf8_lossy(&ev.comm[..end]).to_string()
    };
    let now = super::now_ms();
    Some(ConnSnapshot {
        key: ConnKey {
            protocol: Protocol::from_u8(ev.protocol),
            laddr: Some(laddr),
            lport: Some(ev.sport),
            raddr: Some(raddr),
            rport: Some(ev.dport),
            pid: if ev.pid == 0 { None } else { Some(ev.pid) },
        },
        direction: match ev.direction {
            1 => Direction::Outbound,
            2 => Direction::Inbound,
            _ => Direction::Unknown,
        },
        comm: if comm.is_empty() { None } else { Some(comm) },
        uid: Some(ev.uid),
        bytes_sent: ev.bytes_sent,
        bytes_recv: ev.bytes_recv,
        first_seen_ms: now,
        last_seen_ms: now,
        domain: None,
        state: None,
    })
}
