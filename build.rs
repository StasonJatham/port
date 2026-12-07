use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    for variable in [
        "RUSTC_LINKER",
        "DEVELOPER_DIR",
        "SDKROOT",
        "MACOSX_DEPLOYMENT_TARGET",
    ] {
        println!("cargo:rerun-if-env-changed={variable}");
    }
    let flags = [
        "-Wl,-delay_framework,Security",
        "-Wl,-delay_framework,CoreFoundation",
    ];
    let directory = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo provides OUT_DIR"));
    let source = directory.join("link-probe.c");
    let linker = env::var_os("RUSTC_LINKER").unwrap_or_else(|| "cc".into());
    if fs::write(&source, "int main(void) { return 0; }\n").is_ok()
        && Command::new(linker)
            .args(flags)
            .arg(source)
            .arg("-o")
            .arg(directory.join("link-probe"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    {
        for flag in flags {
            println!("cargo:rustc-link-arg-bin=port={flag}");
        }
    }
}
