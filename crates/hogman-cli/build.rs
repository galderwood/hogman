fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // Match Linux/macOS 8 MiB main-thread stack on Windows MSVC (default is 1 MiB,
    // which can overflow on CLI async dispatch and ML-KEM-768 frames).
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        println!("cargo:rustc-link-arg-bins=/STACK:8388608");
    }
}
