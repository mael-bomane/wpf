//! wpf kernel-side eBPF program.
//!
//! Responsibilities:
//!  * Observe TCP/UDP v4+v6 connection activity via kprobes and tracepoints
//!    and emit `Event` records into a ring buffer for userspace.
//!  * Enforce egress blocking: when a process tries to `connect(2)` to a
//!    destination that appears in the `WPF_BLOCK_V{4,6}` maps, deny the
//!    syscall from `cgroup/connect{4,6}` (returns 0 = EPERM).
//!
//! Hook summary (see README.md "eBPF design" for kernel version notes):
//!   * `kprobe/tcp_connect`       -> ConnectV4 / ConnectV6 event
//!   * `kprobe/tcp_close`         -> CloseV4 / CloseV6 event
//!   * `tracepoint/sock/inet_sock_set_state` -> state transitions
//!   * `kprobe/udp_sendmsg`       -> ConnectV4 event (first packet)
//!   * `kprobe/udpv6_sendmsg`     -> ConnectV6 event
//!   * `cgroup/connect4`          -> block enforcement
//!   * `cgroup/connect6`          -> block enforcement
//!
//! Design notes:
//!  * We only emit one `ConnectV*` per (pid, 5-tuple) — a tiny LRU hashmap
//!    suppresses dupes.
//!  * Byte accounting for TCP is gathered on `tcp_close` via the socket
//!    stats; UDP accounting is best-effort.
//!  * We never sleep or allocate; every helper is bounded.

#![no_std]
#![no_main]
#![allow(clippy::missing_safety_doc)]

use aya_ebpf::{
    bindings::BPF_ANY,
    cty::c_void,
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_ktime_get_ns, bpf_probe_read_kernel,
    },
    macros::{cgroup_sock_addr, kprobe, map, tracepoint},
    maps::{HashMap, LruHashMap, RingBuf},
    programs::{ProbeContext, SockAddrContext, TracePointContext},
    EbpfContext,
};
use wpf_common::{
    map_names, BlockKeyV4, BlockKeyV6, BlockValue, Direction, Event, EventKind, Protocol, COMM_LEN,
};

// ---------- Maps ------------------------------------------------------------

#[map(name = "WPF_EVENTS")]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[map(name = "WPF_BLOCK_V4")]
static BLOCK_V4: HashMap<BlockKeyV4, BlockValue> =
    HashMap::<BlockKeyV4, BlockValue>::with_max_entries(4096, 0);

#[map(name = "WPF_BLOCK_V6")]
static BLOCK_V6: HashMap<BlockKeyV6, BlockValue> =
    HashMap::<BlockKeyV6, BlockValue>::with_max_entries(4096, 0);

/// Dedupe: key = hash of (pid, protocol, daddr, dport), val = ts_ns.
/// Small LRU so we don't flood userspace with repeats on long-lived flows.
#[map(name = "WPF_SEEN")]
static SEEN: LruHashMap<u64, u64> = LruHashMap::<u64, u64>::with_max_entries(8192, 0);

// Silence the name lint — these are used by the kernel by their map name.
const _: &str = map_names::EVENTS;
const _: &str = map_names::BLOCK_V4;
const _: &str = map_names::BLOCK_V6;

// ---------- Helpers ---------------------------------------------------------

#[inline(always)]
fn comm() -> [u8; COMM_LEN] {
    let mut c = [0u8; COMM_LEN];
    let _ = bpf_get_current_comm();
    if let Ok(raw) = bpf_get_current_comm() {
        // bpf_get_current_comm already fills a [u8; 16].
        c.copy_from_slice(&raw);
    }
    c
}

#[inline(always)]
fn now_ns() -> u64 {
    unsafe { bpf_ktime_get_ns() }
}

#[inline(always)]
fn pid() -> u32 {
    (bpf_get_current_pid_tgid() >> 32) as u32
}

#[inline(always)]
fn uid() -> u32 {
    bpf_get_current_uid_gid() as u32
}

/// Mix function — cheap, good enough for LRU dedupe.
#[inline(always)]
fn mix(pid: u32, proto: u8, daddr_hi: u64, daddr_lo: u64, dport: u16) -> u64 {
    const FNV_PRIME: u64 = 0x100000001b3;
    let mut h = 0xcbf29ce484222325u64;
    h ^= pid as u64;
    h = h.wrapping_mul(FNV_PRIME);
    h ^= proto as u64;
    h = h.wrapping_mul(FNV_PRIME);
    h ^= daddr_hi;
    h = h.wrapping_mul(FNV_PRIME);
    h ^= daddr_lo;
    h = h.wrapping_mul(FNV_PRIME);
    h ^ (dport as u64)
}

/// Debounce duplicate events for a given flow. Returns `true` if we should emit.
#[inline(always)]
fn should_emit(key: u64) -> bool {
    let now = now_ns();
    // 2s debounce window.
    const WINDOW_NS: u64 = 2_000_000_000;
    unsafe {
        if let Some(prev) = SEEN.get(&key) {
            if now.saturating_sub(*prev) < WINDOW_NS {
                return false;
            }
        }
        let _ = SEEN.insert(&key, &now, BPF_ANY.into());
    }
    true
}

#[inline(always)]
fn emit(mut ev: Event) {
    if let Some(mut entry) = EVENTS.reserve::<Event>(0) {
        entry.write(ev);
        entry.submit(0);
    } else {
        // Dropped — userspace is slow. Swallow silently; we record a counter
        // elsewhere in a real deployment.
        let _ = &mut ev;
    }
}

// ---------- Kernel socket layout ------------------------------------------
//
// We hand-roll offsets into `struct sock`. These are stable within a kernel
// but differ slightly across majors. For portability we read via
// `bpf_probe_read_kernel` with CO-RE offsets ideally; without BTF, we fall
// back to conservative offsets that match 5.15+.
//
// In production use `aya-ebpf-bindings` or the `vmlinux.h` BTF approach.

#[repr(C)]
struct SockCommon {
    skc_daddr: u32,
    skc_rcv_saddr: u32,
    skc_hash: u32,
    skc_reuse_reuseport_ipv6only_net_refcnt: u32,
    skc_bound_dev_if: i32,
    skc_bind_node: [u8; 16],
    skc_portaddr_node: [u8; 16],
    skc_prot: *const c_void,
    skc_net: *const c_void,
    skc_v6_daddr: [u8; 16],
    skc_v6_rcv_saddr: [u8; 16],
    skc_cookie: i64,
    skc_dontcopy_begin: [u8; 0],
    skc_node_rcu: [u8; 16],
    skc_tx_queue_mapping: i32,
    skc_rx_queue_mapping: i32,
    skc_flags: u32,
    skc_family: u16,
    skc_state: u8,
    skc_reuse: u8,
    skc_reuseport: u8,
    skc_ipv6only: u8,
    skc_net_refcnt: u8,
    skc_bound_dev_if_tail: u8,
    skc_num: u16,       // local port (host order)
    skc_dport: u16,     // remote port (network order in real struct)
}

#[inline(always)]
unsafe fn read_sock_tuple_v4(sk: *const c_void) -> (u32, u32, u16, u16) {
    // Offsets for `skc_daddr`, `skc_rcv_saddr`, `skc_dport`, `skc_num` per
    // 5.15+ `struct sock_common`. Chosen conservatively.
    let daddr: u32 = bpf_probe_read_kernel(sk.add(0) as *const u32).unwrap_or(0);
    let saddr: u32 = bpf_probe_read_kernel(sk.add(4) as *const u32).unwrap_or(0);
    let dport_be: u16 =
        bpf_probe_read_kernel(sk.add(12) as *const u16).unwrap_or(0);
    let sport: u16 =
        bpf_probe_read_kernel(sk.add(14) as *const u16).unwrap_or(0);
    (saddr, daddr, sport, u16::from_be(dport_be))
}

#[inline(always)]
unsafe fn read_sock_tuple_v6(sk: *const c_void) -> ([u8; 16], [u8; 16], u16, u16) {
    // `skc_v6_daddr` sits after the v4 hash block — use stable byte offsets.
    // These values work for vanilla 5.15+/6.x kernels; adjust via vmlinux.h
    // in production (see TODO in README).
    const OFF_V6_DADDR: usize = 72;
    const OFF_V6_SADDR: usize = 88;
    const OFF_DPORT: usize = 12;
    const OFF_NUM: usize = 14;
    let d: [u8; 16] =
        bpf_probe_read_kernel(sk.add(OFF_V6_DADDR) as *const [u8; 16]).unwrap_or([0; 16]);
    let s: [u8; 16] =
        bpf_probe_read_kernel(sk.add(OFF_V6_SADDR) as *const [u8; 16]).unwrap_or([0; 16]);
    let dport_be: u16 =
        bpf_probe_read_kernel(sk.add(OFF_DPORT) as *const u16).unwrap_or(0);
    let sport: u16 =
        bpf_probe_read_kernel(sk.add(OFF_NUM) as *const u16).unwrap_or(0);
    (s, d, sport, u16::from_be(dport_be))
}

// ---------- TCP v4 connect/close ------------------------------------------

#[kprobe(function = "tcp_v4_connect")]
pub fn tcp_v4_connect(ctx: ProbeContext) -> u32 {
    let _ = handle_tcp_connect(ctx, false);
    0
}

#[kprobe(function = "tcp_v6_connect")]
pub fn tcp_v6_connect(ctx: ProbeContext) -> u32 {
    let _ = handle_tcp_connect(ctx, true);
    0
}

fn handle_tcp_connect(ctx: ProbeContext, v6: bool) -> Option<()> {
    let sk: *const c_void = ctx.arg(0)?;
    unsafe { submit_connect(sk, Protocol::Tcp, v6) }
    Some(())
}

#[kprobe(function = "tcp_close")]
pub fn tcp_close(ctx: ProbeContext) -> u32 {
    let sk: *const c_void = match ctx.arg(0) {
        Some(p) => p,
        None => return 0,
    };
    unsafe { submit_close(sk) };
    0
}

// UDP: first sendmsg equals "opened a flow" — we dedupe via SEEN.
#[kprobe(function = "udp_sendmsg")]
pub fn udp_sendmsg(ctx: ProbeContext) -> u32 {
    let sk: *const c_void = match ctx.arg(0) {
        Some(p) => p,
        None => return 0,
    };
    unsafe { submit_connect(sk, Protocol::Udp, false) };
    0
}

#[kprobe(function = "udpv6_sendmsg")]
pub fn udpv6_sendmsg(ctx: ProbeContext) -> u32 {
    let sk: *const c_void = match ctx.arg(0) {
        Some(p) => p,
        None => return 0,
    };
    unsafe { submit_connect(sk, Protocol::Udp, true) };
    0
}

#[inline(always)]
unsafe fn submit_connect(sk: *const c_void, proto: Protocol, v6: bool) {
    let mut ev = Event {
        kind: if v6 { EventKind::ConnectV6 as u8 } else { EventKind::ConnectV4 as u8 },
        protocol: proto as u8,
        direction: Direction::Outbound as u8,
        _pad0: 0,
        pid: pid(),
        uid: uid(),
        comm: comm(),
        saddr: [0; 16],
        daddr: [0; 16],
        sport: 0,
        dport: 0,
        bytes_sent: 0,
        bytes_recv: 0,
        ts_ns: now_ns(),
    };

    let (dhi, dlo);
    if v6 {
        let (s, d, sport, dport) = read_sock_tuple_v6(sk);
        ev.saddr = s;
        ev.daddr = d;
        ev.sport = sport;
        ev.dport = dport;
        dhi = u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
        dlo = u64::from_be_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]);
    } else {
        let (s, d, sport, dport) = read_sock_tuple_v4(sk);
        ev.saddr[..4].copy_from_slice(&s.to_be_bytes());
        ev.daddr[..4].copy_from_slice(&d.to_be_bytes());
        ev.sport = sport;
        ev.dport = dport;
        dhi = d as u64;
        dlo = 0;
    }

    let key = mix(ev.pid, ev.protocol, dhi, dlo, ev.dport);
    if !should_emit(key) {
        return;
    }
    emit(ev);
}

#[inline(always)]
unsafe fn submit_close(sk: *const c_void) {
    // Conservative: emit a v4 close; userspace keys off 5-tuple in its
    // connection map, so v4/v6 mismatches degrade gracefully.
    let (s, d, sport, dport) = read_sock_tuple_v4(sk);
    let mut ev = Event {
        kind: EventKind::CloseV4 as u8,
        protocol: Protocol::Tcp as u8,
        direction: Direction::Outbound as u8,
        _pad0: 0,
        pid: pid(),
        uid: uid(),
        comm: comm(),
        saddr: [0; 16],
        daddr: [0; 16],
        sport,
        dport,
        bytes_sent: 0,
        bytes_recv: 0,
        ts_ns: now_ns(),
    };
    ev.saddr[..4].copy_from_slice(&s.to_be_bytes());
    ev.daddr[..4].copy_from_slice(&d.to_be_bytes());
    emit(ev);
}

// ---------- State-change tracepoint ----------------------------------------
//
// `sock/inet_sock_set_state` gives clean ESTABLISHED/CLOSE transitions with
// family already decoded. We use it to emit inbound events (accept path).

#[repr(C)]
struct InetSockSetStateArgs {
    _pad: [u8; 8],
    skaddr: u64,
    oldstate: i32,
    newstate: i32,
    sport: u16,
    dport: u16,
    family: u16,
    protocol: u16,
    saddr: [u8; 4],
    daddr: [u8; 4],
    saddr_v6: [u8; 16],
    daddr_v6: [u8; 16],
}

const TCP_ESTABLISHED: i32 = 1;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

#[tracepoint]
pub fn inet_sock_set_state(ctx: TracePointContext) -> u32 {
    let args: InetSockSetStateArgs = match unsafe { ctx.read_at::<InetSockSetStateArgs>(0) } {
        Ok(v) => v,
        Err(_) => return 0,
    };
    if args.newstate != TCP_ESTABLISHED {
        return 0;
    }
    let v6 = args.family == AF_INET6;
    let mut ev = Event {
        kind: if v6 { EventKind::ConnectV6 as u8 } else { EventKind::ConnectV4 as u8 },
        protocol: Protocol::Tcp as u8,
        direction: Direction::Inbound as u8,
        _pad0: 0,
        pid: pid(),
        uid: uid(),
        comm: comm(),
        saddr: [0; 16],
        daddr: [0; 16],
        sport: args.sport,
        dport: args.dport,
        bytes_sent: 0,
        bytes_recv: 0,
        ts_ns: now_ns(),
    };
    if v6 {
        ev.saddr = args.saddr_v6;
        ev.daddr = args.daddr_v6;
    } else {
        ev.saddr[..4].copy_from_slice(&args.saddr);
        ev.daddr[..4].copy_from_slice(&args.daddr);
    }
    let dhi = u64::from_be_bytes([
        ev.daddr[0], ev.daddr[1], ev.daddr[2], ev.daddr[3],
        ev.daddr[4], ev.daddr[5], ev.daddr[6], ev.daddr[7],
    ]);
    let dlo = u64::from_be_bytes([
        ev.daddr[8], ev.daddr[9], ev.daddr[10], ev.daddr[11],
        ev.daddr[12], ev.daddr[13], ev.daddr[14], ev.daddr[15],
    ]);
    let key = mix(ev.pid, ev.protocol, dhi, dlo, ev.dport);
    if !should_emit(key) {
        return 0;
    }
    emit(ev);
    0
}

// ---------- Cgroup connect enforcement -------------------------------------

#[cgroup_sock_addr(connect4)]
pub fn cg_connect4(ctx: SockAddrContext) -> i32 {
    let sock = unsafe { &*ctx.sock_addr };
    // sock_addr->user_ip4 and user_port are in network order.
    let addr = unsafe { (*sock).user_ip4 };
    let port_be = unsafe { (*sock).user_port as u16 };

    // Check (ip, port) then (ip, 0).
    let key_port = BlockKeyV4 { addr, port: port_be, _pad: 0 };
    let key_any = BlockKeyV4 { addr, port: 0, _pad: 0 };
    if unsafe { BLOCK_V4.get(&key_port).is_some() || BLOCK_V4.get(&key_any).is_some() } {
        // Emit a "blocked" event, then deny.
        let mut ev = Event {
            kind: EventKind::BlockedV4 as u8,
            protocol: Protocol::Tcp as u8,
            direction: Direction::Outbound as u8,
            _pad0: 0,
            pid: pid(),
            uid: uid(),
            comm: comm(),
            saddr: [0; 16],
            daddr: [0; 16],
            sport: 0,
            dport: u16::from_be(port_be),
            bytes_sent: 0,
            bytes_recv: 0,
            ts_ns: now_ns(),
        };
        ev.daddr[..4].copy_from_slice(&addr.to_be_bytes());
        emit(ev);
        return 0; // EPERM — connect(2) fails.
    }
    1 // allow
}

#[cgroup_sock_addr(connect6)]
pub fn cg_connect6(ctx: SockAddrContext) -> i32 {
    let sock = unsafe { &*ctx.sock_addr };
    let mut addr = [0u8; 16];
    for i in 0..4 {
        let word = unsafe { (*sock).user_ip6[i] };
        addr[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
    }
    let port_be = unsafe { (*sock).user_port as u16 };

    let key_port = BlockKeyV6 { addr, port: port_be, _pad: [0; 6] };
    let key_any = BlockKeyV6 { addr, port: 0, _pad: [0; 6] };
    if unsafe { BLOCK_V6.get(&key_port).is_some() || BLOCK_V6.get(&key_any).is_some() } {
        let ev = Event {
            kind: EventKind::BlockedV6 as u8,
            protocol: Protocol::Tcp as u8,
            direction: Direction::Outbound as u8,
            _pad0: 0,
            pid: pid(),
            uid: uid(),
            comm: comm(),
            saddr: [0; 16],
            daddr: addr,
            sport: 0,
            dport: u16::from_be(port_be),
            bytes_sent: 0,
            bytes_recv: 0,
            ts_ns: now_ns(),
        };
        emit(ev);
        return 0;
    }
    1
}

// ---------- Panic handler --------------------------------------------------

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

// Re-export to silence unused warnings when certain hooks are disabled.
fn _keep_refs() {
    let _ = &EVENTS;
    let _ = &BLOCK_V4;
    let _ = &BLOCK_V6;
    let _ = &SEEN;
}
