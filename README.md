# NetMon Pro — 100% Rust Network Monitor (Aya eBPF)

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│  KERNEL SPACE                                           │
│  netmon-ebpf/src/main.rs  (Rust, no_std, Aya eBPF)    │
│  kprobes: tcp_sendmsg/recvmsg, udp_sendmsg/recvmsg     │
│  Maps: RingBuf (events), HashMap (blocked PIDs), Array  │
└────────────────────┬────────────────────────────────────┘
                     │ zero-copy ring buffer
┌────────────────────▼────────────────────────────────────┐
│  USER SPACE                                             │
│  netmon/src/main.rs  (Rust, Tokio async, Aya)          │
│  • Loads eBPF bytecode embedded at compile time        │
│  • Tokio task consumes ring buffer events              │
│  • Slint GUI: Live Traffic, Analytics, Process Map     │
│  • nftables blocking via nft(8)                        │
│  • CSV + HTML analytics export                         │
└─────────────────────────────────────────────────────────┘
```

**No C code anywhere.** The eBPF kernel program is written in Rust and
compiled to BPF bytecode by `aya-build` during `cargo build`.

## Prerequisites

```bash
# 1. Rust nightly + BPF target
rustup toolchain install nightly
rustup target add bpfel-unknown-none --toolchain nightly

# 2. bpf-linker (needed by aya-build)
cargo install bpf-linker

# 3. System dependencies
sudo apt install libslint-dev   # or: cargo will download slint
```

## Build

```bash
cargo build --release
```

The build script (`netmon/build.rs`) automatically:
1. Cross-compiles `netmon-ebpf` to `bpfel-unknown-none`
2. Embeds the BPF object file into the userspace binary
3. Compiles the Slint UI

## Run

eBPF + nftables require elevated privileges:

```bash
# Option A — sudo
sudo ./target/release/netmon

# Option B — capabilities (preferred, no sudo on every run)
sudo setcap cap_net_admin,cap_net_raw,cap_sys_admin+eip target/release/netmon
./target/release/netmon
# Note: setcap is cleared on each cargo build, re-run it after rebuilding.
```

## Output files

| File | Location |
|------|----------|
| CSV export | `~/network_report.csv` |
| Analytics HTML | `~/network_analytics.html` |

## Thread-level visibility

Each flow row in Live Traffic shows `PID/TID` — the exact kernel thread
that made the socket call, captured directly by the eBPF kprobe via
`bpf_get_current_pid_tgid()`. Thread names come from `bpf_get_current_comm()`
(which returns the calling thread's name in kprobe context), with
`/proc/<pid>/task/<tid>/comm` as a fallback.

## Why Aya?

| | libbpf (old) | Aya (new) |
|---|---|---|
| Kernel BPF code | C (`netmon.bpf.c`) | **Rust** (`netmon-ebpf/src/main.rs`) |
| Userspace | Rust | Rust |
| C toolchain needed | Yes (clang, vmlinux.h) | **No** |
| Build complexity | libbpf-cargo + skeleton | aya-build, one `cargo build` |
| Safety | Unsafe C | Rust ownership in kernel code |
