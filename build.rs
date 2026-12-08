fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!(
        "cargo:rustc-env=PORT_BUILD_TARGET={}",
        std::env::var("TARGET").expect("Cargo provides the target triple")
    );
}
