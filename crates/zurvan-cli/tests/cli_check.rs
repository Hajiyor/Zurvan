#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;

#[test]
fn zurvan_version_and_check_cli_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_zurvan");

    let flag_out = Command::new(bin).arg("--version").output().unwrap();
    assert!(flag_out.status.success());
    let flag_stdout = String::from_utf8(flag_out.stdout).unwrap();
    assert!(flag_stdout.starts_with("Zurvan v0.1.1 Build "));

    let ver_out = Command::new(bin).arg("version").output().unwrap();
    assert!(ver_out.status.success());
    let ver_stdout = String::from_utf8(ver_out.stdout).unwrap();
    assert!(ver_stdout.contains("Zurvan v0.1.1 Build "));
    assert!(ver_stdout.contains("allocator: system"));

    let valid_file = tempfile::Builder::new().suffix(".toml").tempfile().unwrap();
    std::fs::write(
        valid_file.path(),
        r#"
[[inbounds]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1"
listen_port = 1080

[[outbounds]]
tag = "vless-out"
type = "vless"
server = "node.example.com"
server_port = 443
uuid = "550e8400-e29b-41d4-a716-446655440000"

[route]
final = "vless-out"
"#,
    )
    .unwrap();

    let ok_out = Command::new(bin)
        .args(["check", "-c"])
        .arg(valid_file.path())
        .arg("--dump-redacted")
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_stdout = String::from_utf8(ok_out.stdout).unwrap();
    assert!(ok_stdout.contains("is valid"));
    assert!(!ok_stdout.contains("550e8400-e29b-41d4-a716-446655440000"));
    assert!(ok_stdout.contains("[REDACTED]"));

    let invalid_file = tempfile::Builder::new().suffix(".toml").tempfile().unwrap();
    std::fs::write(
        invalid_file.path(),
        r#"
[[outbounds]]
tag = "direct"
type = "direct"

[route]
final = "missing-outbound"
"#,
    )
    .unwrap();

    let err_out = Command::new(bin)
        .args(["check", "-c"])
        .arg(invalid_file.path())
        .output()
        .unwrap();
    assert!(!err_out.status.success());
    let err_stderr = String::from_utf8(err_out.stderr).unwrap();
    assert!(err_stderr.contains("missing-outbound"));

    let rules_in = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
    let rules_out = tempfile::Builder::new().suffix(".zrs").tempfile().unwrap();
    std::fs::write(
        rules_in.path(),
        r#"{"version": 1, "rules": [{"domain_suffix": ["example.org"], "ip_cidr": ["10.0.0.0/8"]}]}"#,
    )
    .unwrap();

    let comp_out = Command::new(bin)
        .args(["compile-rules", "-i"])
        .arg(rules_in.path())
        .arg("-o")
        .arg(rules_out.path())
        .output()
        .unwrap();
    assert!(
        comp_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&comp_out.stderr)
    );
    let rs = zurvan_route::MmapRuleSet::open(rules_out.path()).unwrap();
    assert!(rs.matches_domain("sub.example.org"));
    assert!(rs.matches_ip("10.1.2.3".parse().unwrap()));
}
