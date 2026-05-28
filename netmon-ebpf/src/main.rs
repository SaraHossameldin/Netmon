//! NetMon eBPF kernel program — 100% Rust via Aya
//! Replaces the C netmon.bpf.c entirely.

#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm,
        bpf_get_current_pid_tgid,
        bpf_get_current_uid_gid,
        bpf_ktime_get_ns,
        bpf_probe_read_kernel,
    },
    macros::{kprobe, map},
    maps::{Array, HashMap, RingBuf},
    programs::ProbeContext,

};

// ── Event struct — must match KernelEvent in userspace main.rs ────────────────
// Field order and sizes are byte-for-byte identical.
#[repr(C)]
pub struct Event {
    pub timestamp: u64,
    pub pid:       u32,
    pub tid:       u32,
    pub uid:       u32,
    pub comm:      [u8; 16],
    pub tcomm:     [u8; 16],
    pub src_ip:    u32,
    pub dst_ip:    u32,
    pub src_port:  u16,
    pub dst_port:  u16,
    pub protocol:  u8,
    pub direction: u8,  // 0=send, 1=recv
    pub bytes:     u32,
    pub _pad:      u8,
}

// ── Maps ──────────────────────────────────────────────────────────────────────
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(1 << 24, 0); // 16 MB

#[map]
static BLOCKED_PIDS: HashMap<u32, u8> = HashMap::with_max_entries(1024, 0);

#[map]
static STATS: Array<u64> = Array::with_max_entries(2, 0);

// ── Offsets for sock.__sk_common fields on x86_64 Linux 5.x/6.x ──────────────
// These are stable ABI offsets — same across kernel versions.
// skc_daddr   = offset 0   (u32, destination IP)
// skc_rcv_saddr = offset 4 (u32, source IP)
// skc_dport   = offset 12  (u16, destination port, network byte order)
// skc_num     = offset 14  (u16, source port, host byte order)
const SKC_DADDR_OFFSET:     usize = 0;
const SKC_RCV_SADDR_OFFSET: usize = 4;
const SKC_DPORT_OFFSET:     usize = 12;
const SKC_NUM_OFFSET:       usize = 14;

#[inline(always)]
unsafe fn read_sock_fields(sk: *const u8) -> (u32, u32, u16, u16) {
    let dst_ip:   u32 = bpf_probe_read_kernel(sk.add(SKC_DADDR_OFFSET)     as *const u32).unwrap_or(0);
    let src_ip:   u32 = bpf_probe_read_kernel(sk.add(SKC_RCV_SADDR_OFFSET) as *const u32).unwrap_or(0);
    let dport_be: u16 = bpf_probe_read_kernel(sk.add(SKC_DPORT_OFFSET)     as *const u16).unwrap_or(0);
    let src_port: u16 = bpf_probe_read_kernel(sk.add(SKC_NUM_OFFSET)       as *const u16).unwrap_or(0);
    let dst_port = u16::from_be(dport_be);
    (src_ip, dst_ip, src_port, dst_port)
}

// ── Core submit helper ────────────────────────────────────────────────────────
#[inline(always)]
unsafe fn submit(_ctx: &ProbeContext, sk: *const u8, size: usize, proto: u8, dir: u8) -> i32 {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;

    // Drop if PID is blocked
    if BLOCKED_PIDS.get(&pid).is_some() {
        return 0;
    }

    // Increment total counter
    if let Some(p) = STATS.get_ptr_mut(0) { *p += 1; }

    let mut entry = match EVENTS.reserve::<Event>(0) {
        Some(e) => e,
        None => {
            if let Some(p) = STATS.get_ptr_mut(1) { *p += 1; }
            return 0;
        }
    };

    let e = entry.as_mut_ptr();

    (*e).timestamp = bpf_ktime_get_ns();
    (*e).pid       = pid;
    (*e).tid       = tid;
    (*e).uid       = (bpf_get_current_uid_gid() & 0xFFFF_FFFF) as u32;
    (*e).bytes     = size as u32;
    (*e).protocol  = proto;
    (*e).direction = dir;
    (*e)._pad      = 0;

    // Thread/process name
    (*e).comm  = bpf_get_current_comm().unwrap_or([0u8; 16]);
    (*e).tcomm = (*e).comm; // same in kprobe context

    // Read socket addresses via safe probe_read
    let (src_ip, dst_ip, src_port, dst_port) = read_sock_fields(sk);
    (*e).src_ip   = src_ip;
    (*e).dst_ip   = dst_ip;
    (*e).src_port = src_port;
    (*e).dst_port = dst_port;

    entry.submit(0);
    0
}

// ── kprobe handlers ───────────────────────────────────────────────────────────

#[kprobe]
pub fn tcp_sendmsg(ctx: ProbeContext) -> u32 {
    let sk: *const u8 = match ctx.arg(0) { Some(p) => p, None => return 0 };
    let sz: usize     = match ctx.arg(2) { Some(s) => s, None => return 0 };
    unsafe { submit(&ctx, sk, sz, 6, 0) as u32 }
}

#[kprobe]
pub fn tcp_recvmsg(ctx: ProbeContext) -> u32 {
    let sk: *const u8 = match ctx.arg(0) { Some(p) => p, None => return 0 };
    let sz: usize     = match ctx.arg(2) { Some(s) => s, None => return 0 };
    unsafe { submit(&ctx, sk, sz, 6, 1) as u32 }
}

#[kprobe]
pub fn udp_sendmsg(ctx: ProbeContext) -> u32 {
    let sk: *const u8 = match ctx.arg(0) { Some(p) => p, None => return 0 };
    let sz: usize     = match ctx.arg(2) { Some(s) => s, None => return 0 };
    unsafe { submit(&ctx, sk, sz, 17, 0) as u32 }
}

#[kprobe]
pub fn udp_recvmsg(ctx: ProbeContext) -> u32 {
    let sk: *const u8 = match ctx.arg(0) { Some(p) => p, None => return 0 };
    let sz: usize     = match ctx.arg(2) { Some(s) => s, None => return 0 };
    unsafe { submit(&ctx, sk, sz, 17, 1) as u32 }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { loop {} }
