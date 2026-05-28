use std::path::PathBuf;
use std::process::Command;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Compile Slint UI
    slint_build::compile("ui/appwindow.slint")?;
    println!("cargo:rerun-if-changed=ui/appwindow.slint");
    println!("cargo:rerun-if-changed=../netmon-ebpf/src/main.rs");

    let out_dir   = PathBuf::from(std::env::var("OUT_DIR")?);
    let workspace = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?)
        .parent().unwrap().to_path_buf();

    // Build the eBPF crate directly — bypassing aya-build's broken copy logic
    let ebpf_target_dir = out_dir.join("ebpf-target");
    std::fs::create_dir_all(&ebpf_target_dir)?;

    let status = Command::new("rustup")
        .args([
            "run", "nightly", "cargo", "build",
            "--package", "netmon-ebpf",
            "--release",
            "--target", "bpfel-unknown-none",
            "-Z", "build-std=core",
            "--target-dir",
        ])
        .arg(&ebpf_target_dir)
        .current_dir(&workspace)
        .status()?;

    if !status.success() {
        return Err("Failed to compile netmon-ebpf".into());
    }

    // Copy the resulting ELF to OUT_DIR/netmon_ebpf for include_bytes_aligned!
    let src = ebpf_target_dir
        .join("bpfel-unknown-none")
        .join("release")
        .join("netmon-ebpf");
    let dst = out_dir.join("netmon_ebpf");

    std::fs::copy(&src, &dst)?;

    Ok(())
}
