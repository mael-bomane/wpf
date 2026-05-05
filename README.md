# wpf — Watchful Packet Firewall

A production-minded Rust TUI for observing and controlling the connections
leaving and entering your Linux host, powered by an [Aya]-based eBPF data
plane and a [Ratatui] + Crossterm frontend.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ wpf  Watchful Packet Firewall   42 conn · 7 rules · up 314s   [Live][Rules]…│
├─────────────────────────────────────────────┬───────────────────────────────┤
│  LIVE CONNECTIONS              sort: bytes▼ │        Inspector              │
│                                             │                               │
│  ★ tcp 1402 firefox  10.0.0.3:52110 →       │ process firefox               │
│      140.82.114.4:443 github.com ESTAB 42K  │ pid     1402                  │
│    udp 1221 syst…d-r 10.0.0.3:58123 →       │ cmd     /usr/lib/firefox ...  │
│      8.8.8.8:53      dns.google       FLOW  │ proto   TCP                   │
│  ⛔ tcp 3301 curl     10.0.0.3:43502 →       │ remote  140.82.114.4:443     │
│      91.189.91.43:80 archive.ubun… TIME_W   │ bytes   tx 24k · rx 18k       │
│                                             │ first   13:04:02              │
│                                             │ last    13:08:19              │
├─────────────────────────────────────────────┴───────────────────────────────┤
│  q quit · Tab view · / search · s sort · b block · u unblock · p propose    │
└─────────────────────────────────────────────────────────────────────────────┘
```

[Aya]: https://aya-rs.dev
[Ratatui]: https://ratatui.rs

## Features

- **Live connection table** — TCP/UDP, IPv4 + IPv6, protocol, state, PID,
  process, local/remote 5-tuple, byte counters, age. Sortable, filterable,
  colour-coded for _blocked_, _suspicious_, _marked_, _selected_.
- **Inspector pane** — full process command line, UID, timestamps, domain
  (via reverse-DNS cache), current enforcement status.
- **Rules engine** — block by remote IP, IP:port, domain, process name, or
  PID. Session-only or persistent scope. Kernel-enforceable targets (IP and
  IP:port) are pushed into eBPF hash maps consulted by `cgroup/connect{4,6}`
  so the syscall is denied at connect time. Non-kernel targets are enforced
  in userspace by driving new entries into the kernel map as soon as a
  process/domain hits.
- **History view** — every observed event and operator action is persisted
  in SQLite with a documented schema (`store/schema.rs`). Repeat-offender
  detection suggests candidate block rules via the `p` review screen.
- **Forensic export** — `wpf export` writes JSONL or CSV from the full
  history table.
- **Strict eBPF mode** — wpf requires a working kernel data plane. If the
  compiled object is missing or capabilities are insufficient, startup
  fails with a clear error rather than silently degrading.

## Architecture

```
          ┌─────────────────────────────────────┐
          │           wpf (binary)              │
          └───────────────┬─────────────────────┘
                          │ broadcast<ConnEvent>
 ┌────────────┐  ringbuf  │      ┌───────────────────┐
 │  wpf-ebpf  ├───────────▼──────▶ event decoder      │
 │  kprobes   │                  │ /proc + DNS enrich │
 │  tracepts  │                  └────────┬──────────┘
 │  cg_conn4  │                           │
 │  cg_conn6  │             ┌─────────────┼──────────────┐
 │  HashMap   │   updates   │             ▼              ▼
 │  block_v4  ◀────────────┐│   ┌────────────────┐ ┌──────────────┐
 │  block_v6  │            ││   │  SQLite (wpf.db)│ │  TUI (Ratatui)│
 └────────────┘            ││   └────────────────┘ └──────────────┘
                           └┤
                      rule engine (Arc<dyn Enforcer>)
```

Modules (userspace, `wpf` crate):

- `bus.rs` — `ConnEvent`/`ConnSnapshot` and the broadcast channel.
- `ebpf::loader` — real Aya loader, attach points, ring-buffer reader.
- `store::*` — SQLite (WAL, pool) + migrations + event schema.
- `rules::*` — in-memory rule index, enforcer trait, eBPF bridge.
- `enrich::{proc,dns}` — /proc and reverse-DNS enrichment.
- `persist.rs` — subscriber that writes events to SQLite.
- `tui::*` — Ratatui views (`live`, `rules`, `history`, `help`,
  `settings`), input loop, notifications, theme.

Crates:

- `wpf-common` — `#[repr(C)]` shared types for the kernel/userspace wire.
- `wpf-ebpf` — `#![no_std]` kernel programs (built for
  `bpfel-unknown-none`).
- `wpf` — binary + library with the TUI, store, and CLI.

## Build

`rust-toolchain.toml` pins nightly with `rust-src` and the
`bpfel-unknown-none` target — `rustup` fetches them automatically on
first `cargo` invocation.

```bash
# bpf-linker is the LLVM-backed linker Aya needs.
cargo install bpf-linker

# 1) Build the eBPF object.
cargo build-ebpf                   # aliased in .cargo/config.toml

# 2) Build the userspace binary (embeds the path to the object above).
cargo build --release -p wpf
```

The userspace crate compiles without the eBPF object present (so `cargo
check` works in CI), but runtime startup will fail with an explicit error
unless the object exists at `target/bpfel-unknown-none/release/wpf-ebpf`
(or the path in `WPF_EBPF_OBJ`).

## Run

Loading kprobes/tracepoints/cgroup programs needs privileges:

```bash
# Easiest for dev — full root.
sudo -E ./target/release/wpf

# Or grant just what is needed.
sudo setcap 'cap_bpf,cap_net_admin,cap_perfmon,cap_sys_admin=eip' \
  ./target/release/wpf
./target/release/wpf
```

`cgroup_path` in the config (default `/sys/fs/cgroup`) must be a cgroup v2
hierarchy. Most modern distros ship one out of the box.

### Logs

The TUI owns the terminal, so `tracing` output is redirected to a file.
On startup the binary prints the path on stderr (e.g.
`wpf: logs → ~/.local/state/wpf/wpf.log`). Override with `WPF_LOG=/path`.
On startup the loader logs `eBPF: N program(s) attached`; if `N == 0` the
binary exits with `ebpf error: no eBPF programs attached — check
capabilities …`.

### CLI

| Command                                     | Purpose                          |
| ------------------------------------------- | -------------------------------- |
| `wpf` / `wpf monitor`                       | Launch the TUI.                  |
| `wpf rules list`                            | List all rules.                  |
| `wpf rules add ip=1.2.3.4 --note "ads"`     | Add a persistent block rule.     |
| `wpf rules add proc=zoom --session`         | Add a session-only process rule. |
| `wpf rules remove 12`                       | Remove rule by id.               |
| `wpf rules import path.json`                | Import rules from JSON.          |
| `wpf export --out log.jsonl --format jsonl` | Export history.                  |

### Keyboard reference

Press `?` at any time in the TUI for the in-app help screen.

| Key                 | Action                                            |
| ------------------- | ------------------------------------------------- |
| `q` / `Ctrl-C`      | Quit (with confirmation).                         |
| `Tab` / `Shift-Tab` | Cycle tabs.                                       |
| `1`–`5`             | Jump to Live / Rules / History / Help / Settings. |
| `j`/`k`, arrows     | Move selection.                                   |
| `g` / `G`           | First / last row.                                 |
| `/`                 | Search filter; `Esc` clears.                      |
| `s` / `r`           | Cycle sort column / reverse order.                |
| `Space`             | Mark/unmark row.                                  |
| `b`                 | Block modal for selected row (choose scope).      |
| `u`                 | Unblock (removes matching rule).                  |
| `p`                 | Propose rules from repeat offenders in history.   |
| `d`                 | Delete selected rule.                             |
| `Enter`             | Toggle selected rule's active state.              |

## eBPF design

| Responsibility                 | Hook                                   | Program                        |
| ------------------------------ | -------------------------------------- | ------------------------------ |
| TCP connect observability (v4) | `kprobe/tcp_v4_connect`                | `tcp_v4_connect`               |
| TCP connect observability (v6) | `kprobe/tcp_v6_connect`                | `tcp_v6_connect`               |
| TCP close + byte accounting    | `kprobe/tcp_close`                     | `tcp_close`                    |
| UDP first-send observability   | `kprobe/udp_sendmsg` + `udpv6_sendmsg` | `udp_sendmsg`, `udpv6_sendmsg` |
| Inbound accept path            | `tracepoint/sock/inet_sock_set_state`  | `inet_sock_set_state`          |
| Egress enforcement (v4)        | `cgroup/connect4`                      | `cg_connect4`                  |
| Egress enforcement (v6)        | `cgroup/connect6`                      | `cg_connect6`                  |

Maps:

- `WPF_EVENTS` — `RingBuf`, 256 KiB; events to userspace.
- `WPF_BLOCK_V4` — `HashMap<BlockKeyV4, BlockValue>`, 4096 entries.
- `WPF_BLOCK_V6` — `HashMap<BlockKeyV6, BlockValue>`, 4096 entries.
- `WPF_SEEN` — `LruHashMap<u64, u64>`, 8192 entries; per-flow dedupe.

### Honest limitations

- **Per-process blocking is not cleanly kernel-enforceable** with
  `cgroup/connect*` alone — those hooks see the connecting task but
  don't know the process _name_ (only PID). We implement process-name
  rules in userspace by pushing the connection's remote IP into
  `WPF_BLOCK_V4/V6` as soon as an event from a banned `comm` arrives.
  The first connection attempt may succeed before the rule is installed;
  subsequent attempts are denied by the kernel. This tradeoff is
  documented in `rules::enforcer::Enforcer` docs.
- **UDP is connectionless**, so `udp_sendmsg` gives a close-enough "new
  flow" signal but may generate extra events under heavy packet loss /
  retransmission. The in-kernel LRU dedupe (`WPF_SEEN`) keeps this
  bounded. UDP rows show `tx 0 · rx 0` because byte counters are only
  collected on `tcp_close`.
- **Kernel struct offsets** are hand-rolled in `wpf-ebpf/src/main.rs`
  for `struct sock_common`. They're stable across 5.15+ but not across
  major kernel refactors. For production deployments you want BTF +
  CO-RE via `aya-ebpf-bindings` — TODO noted in the source.
- **Domain rules** require runtime resolution. We maintain a tiny
  reverse-DNS cache and re-check domain rules in userspace; we do _not_
  attempt to parse DNS inside the kernel.
- **Byte counters** for TCP are gathered at `tcp_close` via the socket
  stats; in-flight counters shown in the UI reflect last-emit values.
- **`PROCESS` column shows kernel `comm`** (16-byte `task->comm`), which
  for threaded daemons is the thread name (`pool-29`, `tokio-runtime-w…`)
  rather than the parent binary. The Inspector pane reads
  `/proc/<pid>/cmdline` so the full command line is still visible.

### Missing-capability handling

If `bpf()` loads fail, if the cgroup mount is missing, if the compiled
object isn't present, or if zero programs ended up attached, wpf exits
with a non-zero status and prints the underlying error. Run with the
required capabilities:

```
sudo setcap 'cap_bpf,cap_net_admin,cap_perfmon,cap_sys_admin=eip' \
  ./target/release/wpf
```

Individual attach failures (e.g. a kernel built without UDP tracepoints)
are logged at `WARN` and skipped — wpf only fails hard if the entire
attach set comes up empty.

## Storage layout

SQLite database at `$XDG_DATA_HOME/wpf/wpf.db` (overridable via
`--db`/`config.toml`). Tables:

| Table            | Purpose                                    |
| ---------------- | ------------------------------------------ |
| `sessions`       | One row per daemon run.                    |
| `events`         | Every connect / close / block observation. |
| `rules`          | Active and historical rules.               |
| `actions`        | Operator audit log.                        |
| `schema_version` | Migration bookkeeping.                     |

See `wpf/src/store/schema.rs` for the DDL.

## Next steps (post-MVP)

- CO-RE via `aya-ebpf-bindings` + `vmlinux.h` (robust across kernels).
- Domain-level eBPF enforcement via TC + BPF_MAP_TYPE_HASH_OF_MAPS for
  SNI / DoH lookups.
- Rich rule expressions: CIDR (LPM trie), time-of-day windows,
  rate-limits.
- Per-process byte accounting from `sock_ops`.
- Export/import of full rule sets (+ shareable blocklist format).
- Optional mouse support.
- Systemd service unit + journal integration.
- Fuzz tests for the event decoder.

## Tests

```bash
cargo test -p wpf
```

Integration tests (rules round-trip against a temp SQLite DB) live in
`wpf/tests/rules_integration.rs`. Unit tests sit next to their modules.

## License

MIT OR Apache-2.0.
