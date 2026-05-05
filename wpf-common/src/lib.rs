//! Types shared by the kernel-side eBPF program and the userspace daemon.
//!
//! These types are transferred through eBPF ring buffers / maps and MUST have
//! a stable, packed layout. Every struct is `#[repr(C)]` and, when the
//! `bytemuck` feature is enabled (userspace build), derives `Pod`/`Zeroable`
//! so we can cast slices of bytes directly without `unsafe`.

#![cfg_attr(not(feature = "std"), no_std)]

pub const COMM_LEN: usize = 16;

/// Protocol (matches `IPPROTO_*`).
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    Tcp = 6,
    Udp = 17,
    Other = 0,
}

impl Protocol {
    #[inline]
    pub fn from_u8(v: u8) -> Self {
        match v {
            6 => Self::Tcp,
            17 => Self::Udp,
            _ => Self::Other,
        }
    }
}

/// Event kind emitted by the eBPF program.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// New connection / flow observed.
    ConnectV4 = 1,
    ConnectV6 = 2,
    /// Connection ended / socket closed.
    CloseV4 = 3,
    CloseV6 = 4,
    /// Kernel blocked a packet because of a rule in the block map.
    BlockedV4 = 5,
    BlockedV6 = 6,
}

impl EventKind {
    #[inline]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::ConnectV4),
            2 => Some(Self::ConnectV6),
            3 => Some(Self::CloseV4),
            4 => Some(Self::CloseV6),
            5 => Some(Self::BlockedV4),
            6 => Some(Self::BlockedV6),
            _ => None,
        }
    }

    #[inline]
    pub fn is_v6(self) -> bool {
        matches!(self, Self::ConnectV6 | Self::CloseV6 | Self::BlockedV6)
    }
}

/// Direction from the host's point of view.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Direction {
    Outbound = 1,
    Inbound = 2,
    Unknown = 0,
}

/// Fixed-size event payload written to the ring buffer.
///
/// All numeric fields are in host byte order — the eBPF side takes care of
/// byte-swapping kernel `__be*` values before emitting the event.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "bytemuck", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct Event {
    pub kind: u8,        // EventKind
    pub protocol: u8,    // Protocol
    pub direction: u8,   // Direction
    pub _pad0: u8,
    pub pid: u32,
    pub uid: u32,
    pub comm: [u8; COMM_LEN],
    pub saddr: [u8; 16], // v4 uses first 4 bytes, rest zero
    pub daddr: [u8; 16],
    pub sport: u16,
    pub dport: u16,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub ts_ns: u64,      // bpf_ktime_get_ns
}

// Safety: `#[repr(C)]` + derived `Zeroable` guarantee this is valid.
impl Event {
    pub const SIZE: usize = core::mem::size_of::<Self>();
}

/// Rule payload that userspace pushes into the blocked-IP eBPF maps.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
#[cfg_attr(feature = "bytemuck", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct BlockKeyV4 {
    /// Network-order IPv4 address.
    pub addr: u32,
    /// `0` means "any port", otherwise network-order port.
    pub port: u16,
    pub _pad: u16,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
#[cfg_attr(feature = "bytemuck", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct BlockKeyV6 {
    pub addr: [u8; 16],
    pub port: u16,
    pub _pad: [u8; 6],
}

/// Value written alongside a block entry. Kept tiny: we only need to tell
/// the kernel "this exists" plus a small flags byte for future evolution.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
#[cfg_attr(feature = "bytemuck", derive(bytemuck::Pod, bytemuck::Zeroable))]
pub struct BlockValue {
    pub flags: u8,
    pub _pad: [u8; 7],
}

// Aya's map API requires its own marker trait. We gate this behind a
// feature so the no_std eBPF build of this crate doesn't pull aya in.
#[cfg(feature = "aya-pod")]
mod aya_pod_impls {
    use super::{BlockKeyV4, BlockKeyV6, BlockValue};
    unsafe impl aya::Pod for BlockKeyV4 {}
    unsafe impl aya::Pod for BlockKeyV6 {}
    unsafe impl aya::Pod for BlockValue {}
}

pub mod map_names {
    /// Ring buffer feeding events to userspace.
    pub const EVENTS: &str = "WPF_EVENTS";
    /// IPv4 block set — `HashMap<BlockKeyV4, BlockValue>`.
    pub const BLOCK_V4: &str = "WPF_BLOCK_V4";
    /// IPv6 block set — `HashMap<BlockKeyV6, BlockValue>`.
    pub const BLOCK_V6: &str = "WPF_BLOCK_V6";
}
