//! Look for a pre-built eBPF object next to the workspace target/ dir and
//! expose its path as `WPF_EBPF_OBJ_PATH` at compile time. The runtime
//! requires the object to be present at that path — `cargo build-ebpf`
//! must be run before `cargo build -p wpf`.

use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=WPF_EBPF_OBJ");

    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let workspace = manifest.parent().unwrap().to_path_buf();
    let profile_dir = if cfg!(debug_assertions) { "debug" } else { "release" };
    let default_obj = workspace
        .join("target")
        .join("bpfel-unknown-none")
        .join(profile_dir)
        .join("wpf-ebpf");

    let obj = env::var("WPF_EBPF_OBJ").ok().map(PathBuf::from).unwrap_or(default_obj);
    println!("cargo:rustc-env=WPF_EBPF_OBJ_PATH={}", obj.display());
}
