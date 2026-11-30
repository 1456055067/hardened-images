// Smoke test for the `minimal` image: a dynamically linked Rust binary
// (glibc + libgcc_s), exercising panic unwinding, files, env and time.
use std::panic;

fn main() {
    // Unwinding goes through libgcc_s.so.1; this fails if it is missing.
    let caught = panic::catch_unwind(|| panic!("expected test panic"));
    assert!(caught.is_err(), "panic was not caught");

    let bundle = std::fs::read("/etc/ssl/certs/ca-certificates.crt").expect("read CA bundle");
    let certs = bundle.windows(27).filter(|w| w == b"-----BEGIN CERTIFICATE-----").count();
    assert!(certs > 50, "CA bundle has only {certs} certificates");

    assert!(std::path::Path::new("/usr/share/zoneinfo/America/New_York").exists(), "tzdata missing");
    assert!(std::fs::read_to_string("/etc/os-release").unwrap().contains("Ubuntu"), "os-release missing");

    let tmp = std::env::temp_dir().join("check-rust");
    std::fs::write(&tmp, b"ok").expect("write /tmp");
    std::fs::remove_file(&tmp).unwrap();

    println!("check-rust: ok ({certs} CA certificates, unwinding works)");
}
