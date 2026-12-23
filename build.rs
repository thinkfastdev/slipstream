use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/slipstream.rc");
    println!("cargo:rerun-if-changed=assets/slipstream.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let res_path = out_dir.join("slipstream.res");

    let status = Command::new("windres")
        .args([
            "assets/slipstream.rc",
            "-O",
            "res",
            "-o",
            res_path.to_str().expect("utf8 path"),
        ])
        .status();

    match status {
        Ok(s) if s.success() => {
            println!("cargo:rustc-link-arg={}", res_path.display());
        }
        _ => {
            println!("cargo:warning=windres not available; skipping Windows .ico resource embedding");
        }
    }
}
