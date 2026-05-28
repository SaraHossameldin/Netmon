/// NetMon Pro — Linux Network Monitor & Controller
/// CSCE 345 Operating Systems, Spring 2026
///
/// Architecture (ALL RUST via Aya):
///   Kernel  (eBPF Rust — netmon-ebpf crate) → RingBuf → Userspace Rust → Slint GUI
///
/// Satisfied requirements:
///   FR1   eBPF event capture (TCP + UDP, send + recv) — 100% Rust kernel side
///   FR2   Process / user / thread correlation (PID, TID, UID, comm, tcomm, username)
///   FR3   Zero-copy ring buffer transport
///   FR4   Real-time GUI refresh every 1 s
///   FR5   Filters: IP substring, process name, protocol
///   FR6   CSV export with full metadata including thread name
///   NFR4  Ring-buffer overflow counter + GUI warning
///   NFR5  Ctrl-C clean shutdown (nftables rules flushed)
///   NFR6  Flow expiration after 30 s idle
///   NFR8  eBPF verifier-safe code only
///   NFR9  No raw payloads — metadata only
///   NFR10 Unbounded HashMap — handles 100+ concurrent flows
///   NFR12 Three-plane architecture (BPF / agent / GUI)
///   NFR13 100% Rust implementation (Aya bonus)

use anyhow::{Context, Result};
use aya::{
    include_bytes_aligned,
    maps::RingBuf,
    programs::KProbe,
    Ebpf,
};
use aya_log::EbpfLogger;
use slint::VecModel;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Write;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::unix::AsyncFd;

slint::include_modules!();

// ── Embedded eBPF bytecode (compiled from netmon-ebpf Rust crate) ─────────────
// aya-build cross-compiles netmon-ebpf to bpfel-unknown-none and writes the
// object file to OUT_DIR. include_bytes_aligned! embeds it here at compile time.
static NETMON_BPF: &[u8] = include_bytes_aligned!(
    concat!(env!("OUT_DIR"), "/netmon_ebpf")
);

// ── Shared event struct — must match Event in netmon-ebpf/src/main.rs ────────
#[repr(C)]
struct KernelEvent {
    timestamp: u64,
    pid:       u32,
    tid:       u32,
    uid:       u32,
    comm:      [u8; 16],
    tcomm:     [u8; 16],
    src_ip:    u32,
    dst_ip:    u32,
    src_port:  u16,
    dst_port:  u16,
    protocol:  u8,
    direction: u8,
    bytes:     u32,
    _pad:      u8,
}

// ── Flow data ─────────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
struct Flow {
    pid:                 u32,
    tid:                 u32,
    uid:                 u32,
    thread_name:         String,
    comm:                String,
    src_ip:              String,
    src_port:            u16,
    dst_ip:              String,
    dst_port:            u16,
    proto:               u8,
    send_bytes_interval: u64,
    recv_bytes_interval: u64,
    send_bytes_total:    u64,
    recv_bytes_total:    u64,
    last_direction:      &'static str,
    bps:                 u64,
    last_seen:           Instant,
    blocked:             bool,
}

impl Flow {
    fn direction_label(&self) -> &'static str {
        match (self.send_bytes_interval > 0, self.recv_bytes_interval > 0) {
            (true, true)   => "⇅ Both",
            (true, false)  => "↑ Send",
            (false, true)  => "↓ Recv",
            _              => self.last_direction,
        }
    }
    fn total_bytes(&self) -> u64 {
        self.send_bytes_total + self.recv_bytes_total
    }
}

#[derive(Clone, Default)]
struct Filter {
    ip:    String,
    proc:  String,
    proto: String,
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn format_ip(ip: u32) -> String {
    let b = ip.to_be_bytes();
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

fn proto_name(p: u8) -> &'static str {
    match p { 6 => "TCP", 17 => "UDP", _ => "OTHER" }
}

fn format_bps(bps: u64) -> String {
    if bps >= 1_000_000 {
        format!("{:.1} MB/s", bps as f64 / 1_000_000.0)
    } else if bps >= 1_000 {
        format!("{:.1} KB/s", bps as f64 / 1_000.0)
    } else {
        format!("{} B/s", bps)
    }
}

fn parse_bps(s: &slint::SharedString) -> u64 {
    let mut parts = s.split_whitespace();
    let val: f64 = parts.next().and_then(|n| n.parse().ok()).unwrap_or(0.0);
    match parts.next() {
        Some("MB/s") => (val * 1_000_000.0) as u64,
        Some("KB/s") => (val * 1_000.0) as u64,
        _            => val as u64,
    }
}

fn build_uid_map() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    if let Ok(content) = std::fs::read_to_string("/etc/passwd") {
        for line in content.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 3 {
                if let Ok(uid) = parts[2].parse::<u32>() {
                    map.insert(uid, parts[0].to_string());
                }
            }
        }
    }
    map
}

fn flow_matches(flow: &Flow, f: &Filter) -> bool {
    if !f.ip.is_empty() {
        let ip = f.ip.to_lowercase();
        if !flow.src_ip.contains(&ip) && !flow.dst_ip.contains(&ip) {
            return false;
        }
    }
    if !f.proc.is_empty()
        && !flow.comm.to_lowercase().contains(&f.proc.to_lowercase())
    {
        return false;
    }
    if f.proto != "ALL" && !f.proto.is_empty() && proto_name(flow.proto) != f.proto {
        return false;
    }
    true
}

// ── nftables blocking ─────────────────────────────────────────────────────────

fn setup_nftables() {
    let _ = Command::new("nft").args(["delete", "table", "inet", "netmon"]).status();
    let _ = Command::new("nft").args(["add",    "table", "inet", "netmon"]).status();
    let _ = Command::new("nft")
        .args(["add", "chain", "inet", "netmon", "output",
               "{ type filter hook output priority 0 ; policy accept ; }"])
        .status();
    println!("[+] nftables netmon table ready");
}

fn nft_block(pid: u32) {
    let uid = std::fs::read_to_string(format!("/proc/{}/status", pid))
        .unwrap_or_default()
        .lines()
        .find(|l| l.starts_with("Uid:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|u| u.parse::<u32>().ok())
        .unwrap_or(0);
    if uid == 0 { return; }
    let comment = format!("netmon-block-pid{}", pid);
    let _ = Command::new("nft")
        .args(["add", "rule", "inet", "netmon", "output",
               "meta", "skuid", &uid.to_string(), "drop", "comment", &comment])
        .status();
    println!("[+] nft: blocking UID {} (PID {})", uid, pid);
}

fn nft_unblock(pid: u32) {
    let comment = format!("netmon-block-pid{}", pid);
    if let Ok(out) = Command::new("nft").args(["list", "ruleset", "-a"]).output() {
        let rs = String::from_utf8_lossy(&out.stdout);
        for line in rs.lines() {
            if line.contains(&comment) {
                if let Some(h) = line.split("handle").nth(1)
                    .and_then(|s| s.trim().split_whitespace().next())
                {
                    let _ = Command::new("nft")
                        .args(["delete", "rule", "inet", "netmon", "output", "handle", h])
                        .status();
                }
            }
        }
    }
}

fn nft_flush() {
    let _ = Command::new("nft")
        .args(["flush", "chain", "inet", "netmon", "output"])
        .status();
    println!("[+] nft chain flushed");
}

// ── CSV export ────────────────────────────────────────────────────────────────

fn write_csv(
    path: &str,
    map: &HashMap<String, Flow>,
    uid_map: &HashMap<u32, String>,
) -> Result<()> {
    let mut file = File::create(path)?;
    writeln!(file, "PID,TID,UID,Username,Process,Thread,Protocol,Direction,Source,Destination,BPS,TotalBytes,Blocked")?;
    for flow in map.values() {
        let username = uid_map.get(&flow.uid).cloned()
            .unwrap_or_else(|| format!("uid:{}", flow.uid));
        writeln!(
            file,
            "{},{},{},{},{},{},{},{},{}:{},{}:{},{},{},{}",
            flow.pid, flow.tid, flow.uid, username,
            flow.comm, flow.thread_name,
            proto_name(flow.proto), flow.direction_label(),
            flow.src_ip, flow.src_port,
            flow.dst_ip, flow.dst_port,
            flow.bps, flow.total_bytes(), flow.blocked,
        )?;
    }
    println!("[+] Exported {} flows to {}", map.len(), path);
    Ok(())
}

// ── main ──────────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();

    setup_nftables();

    // ── 1. Load eBPF bytecode (compiled from Rust, embedded at build time) ───
    // Box::leak gives bpf 'static lifetime so the ring buffer task can hold it
    let bpf: &'static mut Ebpf = Box::leak(Box::new(
        Ebpf::load(NETMON_BPF).context("Failed to load eBPF program")?
    ));

    if let Err(e) = EbpfLogger::init(bpf) {
        eprintln!("[WARN] eBPF logger init failed: {}", e);
    }

    // ── 2. Attach kprobes ─────────────────────────────────────────────────────
    for (prog_name, fn_name) in [
        ("tcp_sendmsg", "tcp_sendmsg"),
        ("tcp_recvmsg", "tcp_recvmsg"),
        ("udp_sendmsg", "udp_sendmsg"),
        ("udp_recvmsg", "udp_recvmsg"),
    ] {
        let prog: &mut KProbe = bpf.program_mut(prog_name)
            .context(format!("program {} not found", prog_name))?
            .try_into()?;
        prog.load()?;
        prog.attach(fn_name, 0)?;
    }
    println!("[+] eBPF kprobes attached (Rust/Aya)");

    // ── 3. Shared state ───────────────────────────────────────────────────────
    let flows_map: Arc<Mutex<HashMap<String, Flow>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let filter:       Arc<Mutex<Filter>>       = Arc::new(Mutex::new(Filter::default()));
    let blocked_pids: Arc<Mutex<HashSet<u32>>> = Arc::new(Mutex::new(HashSet::new()));
    let uid_map:      Arc<HashMap<u32, String>> = Arc::new(build_uid_map());

    let total_events:     Arc<AtomicU64> = Arc::new(AtomicU64::new(0));
    let drop_events:      Arc<AtomicU64> = Arc::new(AtomicU64::new(0));
    let peak_bps_atomic:  Arc<AtomicU64> = Arc::new(AtomicU64::new(0));
    let total_bytes_ever: Arc<AtomicU64> = Arc::new(AtomicU64::new(0));

    // ── 4. Ring buffer consumer (async Tokio task) ────────────────────────────
    let ring_buf: RingBuf<_> = bpf.map_mut("EVENTS")
        .context("EVENTS map not found")?
        .try_into()?;
    let mut async_fd = AsyncFd::new(ring_buf)?;

    let flows_rb     = Arc::clone(&flows_map);
    let total_rb     = Arc::clone(&total_events);
    let drop_rb      = Arc::clone(&drop_events);

    tokio::spawn(async move {
        loop {
            let mut guard = async_fd.readable_mut().await.unwrap();
            let rb = guard.get_inner_mut();

            while let Some(item) = rb.next() {
                if item.len() < std::mem::size_of::<KernelEvent>() {
                    drop_rb.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                total_rb.fetch_add(1, Ordering::Relaxed);

                let ev = unsafe { &*(item.as_ptr() as *const KernelEvent) };

                let src_ip = format_ip(ev.src_ip);
                let dst_ip = format_ip(ev.dst_ip);
                let comm   = String::from_utf8_lossy(&ev.comm)
                    .trim_matches('\0').to_string();
                let tcomm  = String::from_utf8_lossy(&ev.tcomm)
                    .trim_matches('\0').to_string();

                // 6-tuple key — TID included so each thread gets its own row
                let key = format!(
                    "{}:{}-{}:{}-{}-{}",
                    src_ip, ev.src_port, dst_ip, ev.dst_port, ev.protocol, ev.tid
                );

                let mut map = flows_rb.lock().unwrap();
                let flow = map.entry(key).or_insert_with(|| {
                    let tid = ev.tid;
                    // Thread name: tcomm from kernel, /proc as fallback
                    let thread_name = if !tcomm.is_empty() && tcomm != comm {
                        tcomm.clone()
                    } else {
                        let path = format!("/proc/{}/task/{}/comm", ev.pid, tid);
                        std::fs::read_to_string(&path)
                            .unwrap_or_else(|_| tcomm.clone())
                            .trim().to_string()
                    };
                    Flow {
                        pid: ev.pid, tid, uid: ev.uid,
                        thread_name, comm,
                        src_ip, src_port: ev.src_port,
                        dst_ip, dst_port: ev.dst_port,
                        proto: ev.protocol,
                        send_bytes_interval: 0, recv_bytes_interval: 0,
                        send_bytes_total: 0,    recv_bytes_total: 0,
                        last_direction: "–",
                        bps: 0,
                        last_seen: Instant::now(),
                        blocked: false,
                    }
                });

                if ev.direction == 0 {
                    flow.send_bytes_interval += ev.bytes as u64;
                    flow.send_bytes_total    += ev.bytes as u64;
                    flow.last_direction = "↑ Send";
                } else {
                    flow.recv_bytes_interval += ev.bytes as u64;
                    flow.recv_bytes_total    += ev.bytes as u64;
                    flow.last_direction = "↓ Recv";
                }
                flow.last_seen = Instant::now();
            }
            guard.clear_ready();
        }
    });

    // ── 5. Ctrl-C handler ─────────────────────────────────────────────────────
    let blocked_shutdown = Arc::clone(&blocked_pids);
    ctrlc::set_handler(move || {
        println!("\n[+] Shutting down — flushing nftables rules…");
        drop(blocked_shutdown.lock());
        nft_flush();
        println!("[+] Done. Bye.");
        std::process::exit(0);
    })?;

    // ── 6. Build GUI ──────────────────────────────────────────────────────────
    let ui        = AppWindow::new()?;
    let ui_handle = ui.as_weak();

    // Filter callbacks
    let filter_cb = Arc::clone(&filter);
    ui.on_filter_changed(move |ip, proc, proto| {
        let mut f = filter_cb.lock().unwrap();
        f.ip    = ip.to_string();
        f.proc  = proc.to_string();
        f.proto = proto.to_string();
    });

    let filter_clear = Arc::clone(&filter);
    ui.on_clear_filter(move || {
        *filter_clear.lock().unwrap() = Filter::default();
    });

    // Block / Unblock
    let flows_block   = Arc::clone(&flows_map);
    let blocked_block = Arc::clone(&blocked_pids);
    ui.on_toggle_block(move |pid_str| {
        // pid_str is "PID/TID" — parse the PID part
        let pid: u32 = pid_str.split('/').next()
            .and_then(|s| s.trim().parse().ok()).unwrap_or(0);
        if pid == 0 { return; }
        let mut map = flows_block.lock().unwrap();
        let mut set = blocked_block.lock().unwrap();
        if set.contains(&pid) {
            set.remove(&pid);
            nft_unblock(pid);
            for flow in map.values_mut().filter(|f| f.pid == pid) {
                flow.blocked = false;
            }
        } else {
            set.insert(pid);
            nft_block(pid);
            for flow in map.values_mut().filter(|f| f.pid == pid) {
                flow.blocked = true;
            }
        }
    });

    let flows_unblock_all   = Arc::clone(&flows_map);
    let blocked_unblock_all = Arc::clone(&blocked_pids);
    ui.on_unblock_all(move || {
        let mut map = flows_unblock_all.lock().unwrap();
        let mut set = blocked_unblock_all.lock().unwrap();
        nft_flush();
        set.clear();
        for flow in map.values_mut() { flow.blocked = false; }
    });

    // ── 7. 1-second GUI refresh timer ─────────────────────────────────────────
    let flows_ui       = Arc::clone(&flows_map);
    let filter_ui      = Arc::clone(&filter);
    let uid_map_ui     = Arc::clone(&uid_map);
    let total_ui       = Arc::clone(&total_events);
    let drop_ui        = Arc::clone(&drop_events);
    let peak_ui        = Arc::clone(&peak_bps_atomic);
    let total_bytes_ui = Arc::clone(&total_bytes_ever);

    let timer = slint::Timer::default();
    timer.start(slint::TimerMode::Repeated, Duration::from_secs(1), move || {
        let Some(ui) = ui_handle.upgrade() else { return };

        let mut map  = flows_ui.lock().unwrap();
        let filter   = filter_ui.lock().unwrap().clone();
        let total    = total_ui.load(Ordering::Relaxed);
        let drops    = drop_ui.load(Ordering::Relaxed);

        // Expire idle flows (NFR6)
        map.retain(|_, f| f.last_seen.elapsed() < Duration::from_secs(30));

        if drops > 0 { eprintln!("[WARN] Ring buffer drops: {}", drops); }

        // Build display list
        let mut display_vec: Vec<FlowData> = map.values_mut()
            .filter(|f| flow_matches(f, &filter))
            .map(|flow| {
                flow.bps = flow.send_bytes_interval + flow.recv_bytes_interval;
                let dir = if flow.send_bytes_interval > 0 && flow.recv_bytes_interval > 0 {
                    "⇅ Both"
                } else if flow.send_bytes_interval > 0 {
                    "↑ Send"
                } else if flow.recv_bytes_interval > 0 {
                    "↓ Recv"
                } else {
                    flow.last_direction
                };
                flow.send_bytes_interval = 0;
                flow.recv_bytes_interval = 0;

                let username = uid_map_ui.get(&flow.uid).cloned()
                    .unwrap_or_else(|| format!("uid:{}", flow.uid));

                let display_name = if flow.thread_name.is_empty()
                    || flow.thread_name == flow.comm
                {
                    flow.comm.clone()
                } else {
                    format!("{} · {}", flow.comm, flow.thread_name)
                };

                FlowData {
                    pid:       format!("{}/{}", flow.pid, flow.tid).into(),
                    uid:       flow.uid.to_string().into(),
                    username:  username.into(),
                    comm:      display_name.into(),
                    src:       format!("{}:{}", flow.src_ip, flow.src_port).into(),
                    dst:       format!("{}:{}", flow.dst_ip, flow.dst_port).into(),
                    proto:     proto_name(flow.proto).into(),
                    bps:       format_bps(flow.bps).into(),
                    direction: dir.into(),
                    blocked:   flow.blocked,
                }
            })
            .collect();

        display_vec.sort_by(|a, b| parse_bps(&b.bps).cmp(&parse_bps(&a.bps)));

        let total_flows   = map.len();
        let shown_flows   = display_vec.len();
        let blocked_count = map.values().filter(|f| f.blocked).count();

        // Analytics
        let mut total_bps_sum = 0u64;
        let mut tcp_count = 0i32;
        let mut udp_count = 0i32;
        let mut other_count = 0i32;
        let mut proc_bps_agg: HashMap<String, u64> = HashMap::new();
        let mut ep_map: std::collections::BTreeMap<String, (String, u8)> = Default::default();

        for flow in map.values() {
            total_bps_sum += flow.bps;
            match flow.proto {
                6  => tcp_count   += 1,
                17 => udp_count   += 1,
                _  => other_count += 1,
            }
            *proc_bps_agg.entry(flow.comm.clone()).or_insert(0) += flow.bps;
            ep_map.entry(format!("{}|{}", flow.comm, flow.dst_ip))
                  .or_insert((format!("{}:{}", flow.dst_ip, flow.dst_port), flow.proto));
        }

        let denom   = (tcp_count + udp_count + other_count).max(1);
        let tcp_pct = tcp_count   * 100 / denom;
        let udp_pct = udp_count   * 100 / denom;
        let oth_pct = other_count * 100 / denom;

        let mut proc_vec: Vec<(String, u64)> = proc_bps_agg.into_iter().collect();
        proc_vec.sort_by(|a, b| b.1.cmp(&a.1));
        let top_proc_data: Vec<TopProcess> = proc_vec.iter().take(10).enumerate()
            .map(|(i, (name, bps))| TopProcess {
                rank:  (i + 1).to_string().into(),
                comm:  name.clone().into(),
                bps:   format_bps(*bps).into(),
                total: "—".into(),
                proto: "—".into(),
            }).collect();

        let ep_data: Vec<EndpointLink> = ep_map.iter()
            .map(|(k, (ep, proto))| EndpointLink {
                process:  k.splitn(2, '|').next().unwrap_or("").into(),
                endpoint: ep.clone().into(),
                proto:    proto_name(*proto).into(),
            }).collect();

        ui.set_flows(std::rc::Rc::new(VecModel::from(display_vec.clone())).into());
        ui.set_filtered_flows(std::rc::Rc::new(VecModel::from(display_vec)).into());
        ui.set_top_processes(std::rc::Rc::new(VecModel::from(top_proc_data)).into());
        ui.set_endpoint_links(std::rc::Rc::new(VecModel::from(ep_data)).into());

        let cur_peak = peak_ui.load(Ordering::Relaxed);
        if total_bps_sum > cur_peak { peak_ui.store(total_bps_sum, Ordering::Relaxed); }
        total_bytes_ui.fetch_add(total_bps_sum, Ordering::Relaxed);
        let peak_val       = peak_ui.load(Ordering::Relaxed);
        let total_data_val = total_bytes_ui.load(Ordering::Relaxed);

        ui.set_flow_count(total_flows as i32);
        ui.set_is_root(true);
        ui.set_total_bps(format_bps(total_bps_sum).into());
        ui.set_peak_bps(format_bps(peak_val).into());
        ui.set_total_data(format_bps(total_data_val).replace("/s", "").into());
        ui.set_tcp_count(tcp_count);
        ui.set_udp_count(udp_count);
        ui.set_other_count(other_count);
        ui.set_tcp_percent(tcp_pct);
        ui.set_udp_percent(udp_pct);
        ui.set_other_percent(oth_pct);
        ui.set_status_msg(
            format!("{} flows  |  {} shown  |  {} blocked",
                total_flows, shown_flows, blocked_count).into()
        );
        ui.set_stats_msg(
            format!("Events: {}   Drops: {}", total, drops).into()
        );
    });

    // ── 8. Export CSV ─────────────────────────────────────────────────────────
    let flows_export    = Arc::clone(&flows_map);
    let uid_map_export  = Arc::clone(&uid_map);
    let ui_handle_exp   = ui.as_weak();
    ui.on_export_csv(move || {
        let map  = flows_export.lock().unwrap();
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let path = format!("{}/network_report.csv", home);
        match write_csv(&path, &map, &uid_map_export) {
            Ok(_) => {
                if let Some(ui) = ui_handle_exp.upgrade() {
                    ui.set_export_status(format!("✓ {} flows → {}", map.len(), path).into());
                }
            }
            Err(e) => {
                if let Some(ui) = ui_handle_exp.upgrade() {
                    ui.set_export_status(format!("✗ {}", e).into());
                }
            }
        }
    });

    // ── 9. Analyze ────────────────────────────────────────────────────────────
    let flows_analyze   = Arc::clone(&flows_map);
    let uid_map_analyze = Arc::clone(&uid_map);
    let ui_handle_ana   = ui.as_weak();
    ui.on_analyze_data(move || {
        let map = flows_analyze.lock().unwrap();
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());

        // Write CSV
        let csv_path = format!("{}/network_report.csv", home);
        let _ = write_csv(&csv_path, &map, &uid_map_analyze);

        if map.is_empty() {
            if let Some(ui) = ui_handle_ana.upgrade() {
                ui.set_export_status("✗ No data yet".into());
            }
            return;
        }

        // Protocol counts
        let mut tcp_n = 0u64; let mut udp_n = 0u64; let mut oth_n = 0u64;
        for flow in map.values() {
            match flow.proto { 6 => tcp_n += 1, 17 => udp_n += 1, _ => oth_n += 1 }
        }

        // Top processes by total bytes
        let mut proc_bytes: HashMap<String, u64> = HashMap::new();
        for flow in map.values() {
            *proc_bytes.entry(flow.comm.clone()).or_insert(0) += flow.total_bytes();
        }
        let mut proc_vec: Vec<(String, u64)> = proc_bytes.into_iter().collect();
        proc_vec.sort_by(|a, b| b.1.cmp(&a.1));
        let top10 = proc_vec.iter().take(10).collect::<Vec<_>>();

        let proc_names_json = top10.iter()
            .map(|(n, _)| format!("'{}'", n.replace('"', "'")))
            .collect::<Vec<_>>().join(",");
        let proc_vals_json = top10.iter()
            .map(|(_, v)| v.to_string())
            .collect::<Vec<_>>().join(",");

        // Thread breakdown
        let mut thread_rows = String::new();
        for flow in map.values() {
            if !flow.thread_name.is_empty() && flow.thread_name != flow.comm {
                let username = uid_map_analyze.get(&flow.uid).cloned()
                    .unwrap_or_else(|| format!("uid:{}", flow.uid));
                thread_rows.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}:{}</td><td>{}:{}</td><td>{}</td></tr>\n",
                    flow.pid, flow.tid, flow.comm, flow.thread_name,
                    username, proto_name(flow.proto),
                    flow.src_ip, flow.src_port,
                    flow.dst_ip, flow.dst_port,
                    format_bps(flow.bps),
                ));
            }
        }

        // All flows table
        let mut all_flows: Vec<_> = map.values().collect();
        all_flows.sort_by(|a, b| b.total_bytes().cmp(&a.total_bytes()));
        let mut flow_rows = String::new();
        for flow in &all_flows {
            let username = uid_map_analyze.get(&flow.uid).cloned()
                .unwrap_or_else(|| format!("uid:{}", flow.uid));
            flow_rows.push_str(&format!(
                "<tr><td>{}/{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}:{}</td><td>{}:{}</td><td>{}</td><td>{}</td></tr>\n",
                flow.pid, flow.tid, flow.comm,
                if flow.thread_name.is_empty() || flow.thread_name == flow.comm { "—".to_string() } else { flow.thread_name.clone() },
                username, proto_name(flow.proto), flow.direction_label(),
                flow.src_ip, flow.src_port,
                flow.dst_ip, flow.dst_port,
                format_bps(flow.bps),
                if flow.blocked { "BLOCKED" } else { "—" },
            ));
        }

        let report_path = format!("{}/network_analytics.html", home);
        let html = format!(r###"<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>NetMon Analytics</title>
<script src="https://cdn.plot.ly/plotly-2.35.2.min.js"></script>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:#030810;color:#e0e0e0;font-family:'Courier New',monospace;padding:24px}}
h1{{color:#00ff88;font-size:22px;margin-bottom:6px;letter-spacing:2px}}
h2{{color:#38bdf8;font-size:14px;margin:30px 0 10px;letter-spacing:1px}}
.sub{{color:#1e3050;font-size:11px;margin-bottom:30px}}
.stats{{display:flex;gap:12px;margin-bottom:24px}}
.stat{{background:#050c1a;border:1px solid #0f2040;border-radius:8px;padding:12px 16px;flex:1;text-align:center}}
.sv{{font-size:24px;font-weight:800;color:#00ff88}}
.sl{{font-size:9px;color:#2a4060;letter-spacing:1.5px;margin-top:2px}}
.charts{{display:flex;gap:16px;margin-bottom:30px}}
.chart{{background:#040d1c;border:1px solid #0f2040;border-radius:10px;padding:12px;flex:1}}
table{{width:100%;border-collapse:collapse;font-size:11px;margin-bottom:30px}}
th{{background:#040d1c;color:#1e3050;padding:8px 10px;text-align:left;font-weight:700;letter-spacing:1px;border-bottom:1px solid #0f2040}}
td{{padding:7px 10px;border-bottom:1px solid #060f22;color:#94a3b8}}
tr:nth-child(even) td{{background:#040c1c}}
tr:hover td{{background:#091a38;color:#e2e8f0}}
</style></head><body>
<h1>NETMON PRO — ANALYTICS REPORT</h1>
<div class="sub">100% Rust · Aya eBPF · Live kernel traffic capture</div>
<div class="stats">
  <div class="stat"><div class="sv">{total_flows}</div><div class="sl">TOTAL FLOWS</div></div>
  <div class="stat"><div class="sv" style="color:#38bdf8">{tcp_n}</div><div class="sl">TCP</div></div>
  <div class="stat"><div class="sv" style="color:#c084fc">{udp_n}</div><div class="sl">UDP</div></div>
  <div class="stat"><div class="sv" style="color:#4ade80">{oth_n}</div><div class="sl">OTHER</div></div>
</div>
<div class="charts">
  <div class="chart"><h2>Protocol Distribution</h2><div id="pc" style="height:300px"></div></div>
  <div class="chart"><h2>Top 10 Processes by Total Bytes</h2><div id="bc" style="height:300px"></div></div>
</div>
<h2>Thread-Level Flows (named threads only)</h2>
<table><tr><th>PID</th><th>TID</th><th>PROCESS</th><th>THREAD</th><th>USER</th><th>PROTO</th><th>SOURCE</th><th>DEST</th><th>BPS</th></tr>
{thread_rows}</table>
<h2>All Flows</h2>
<table><tr><th>PID/TID</th><th>PROCESS</th><th>THREAD</th><th>USER</th><th>PROTO</th><th>DIR</th><th>SOURCE</th><th>DEST</th><th>BPS</th><th>STATUS</th></tr>
{flow_rows}</table>
<script>
var dk={{paper_bgcolor:'#040d1c',plot_bgcolor:'#040d1c',font:{{color:'#94a3b8',family:'Courier New'}}}};
Plotly.newPlot('pc',[{{type:'pie',labels:['TCP','UDP','OTHER'],values:[{tcp_n},{udp_n},{oth_n}],
  marker:{{colors:['#38bdf8','#c084fc','#4ade80']}},hole:0.4,textinfo:'label+percent',
  textfont:{{color:'#e0e0e0'}}}}],
  Object.assign({{showlegend:true,margin:{{t:20,b:20,l:20,r:20}}}},dk),
  {{responsive:true,displayModeBar:false}});
Plotly.newPlot('bc',[{{type:'bar',x:[{proc_names_json}],y:[{proc_vals_json}],
  marker:{{color:'#00ff88',opacity:0.85}}}}],
  Object.assign({{margin:{{t:20,b:80,l:60,r:20}},
  xaxis:{{gridcolor:'#0f2040',tickangle:-30}},yaxis:{{gridcolor:'#0f2040',title:'Bytes'}}}},dk),
  {{responsive:true,displayModeBar:false}});
</script></body></html>"###,
            total_flows = map.len(),
            tcp_n = tcp_n, udp_n = udp_n, oth_n = oth_n,
            proc_names_json = proc_names_json,
            proc_vals_json  = proc_vals_json,
            thread_rows = thread_rows,
            flow_rows   = flow_rows,
        );

        if let Ok(mut f) = File::create(&report_path) {
            let _ = f.write_all(html.as_bytes());
            let uri = format!("file://{}", report_path);
            if webbrowser::open(&uri).is_err() {
                let _ = Command::new("xdg-open").arg(&uri).spawn();
            }
            if let Some(ui) = ui_handle_ana.upgrade() {
                ui.set_export_status(format!("✓ Analytics → {}", report_path).into());
            }
        }
    });

    // ── 10. Clear data ────────────────────────────────────────────────────────
    let flows_clear = Arc::clone(&flows_map);
    ui.on_clear_data(move || {
        flows_clear.lock().unwrap().clear();
        println!("[+] Flow table cleared");
    });

    // ── 11. Run Slint event loop ──────────────────────────────────────────────
    println!("[+] NetMon GUI launched (Aya/Rust eBPF)");
    ui.run()?;
    Ok(())
}
