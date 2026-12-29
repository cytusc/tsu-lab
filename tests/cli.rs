use std::process::Command;

fn kernel() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tsu-lab"));
    cmd.env_remove("TSULAB_SUBSCRIPTION");
    cmd
}

#[test]
fn managed_adapter_is_check_only() {
    let path = std::env::temp_dir().join(format!("tsulab-{}-adapter.toml", std::process::id()));
    let raw = include_str!("../example.toml").replace(
        "mode = \"proxy\"",
        "mode = \"adapter\"\nmanaged-adapter = true\ntun-mtu = 1400",
    );
    std::fs::write(&path, &raw).unwrap();
    let check = || {
        kernel()
            .arg("--config")
            .arg(&path)
            .arg("--check")
            .output()
            .unwrap()
    };
    assert!(check().status.success());
    std::fs::write(&path, raw.replace("1400", "100")).unwrap();
    assert!(!check().status.success());
    std::fs::remove_file(path).unwrap();
}

#[test]
fn tsui_config_check() {
    let output = kernel()
        .args(["-config", "example.toml", "--check"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let summary = String::from_utf8(output.stdout).unwrap();
    assert!(summary.contains("tsubasa"));
    assert!(!summary.contains("fixture-only"));
    assert!(!summary.contains("127.0.0.1"));
}

#[test]
fn refuse_remote_plain_http_without_echoing_url() {
    let output = kernel()
        .env(
            "TSULAB_SUBSCRIPTION",
            "http://example.invalid/fixture-private-token",
        )
        .args(["-config", "example.toml", "--check"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let message = String::from_utf8(output.stderr).unwrap();
    assert!(message.contains("HTTPS"));
    assert!(!message.contains("fixture-private-token"));
}

#[test]
fn help_version_and_offline_check() {
    let help = kernel().arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--check"));
    let version = kernel().arg("--version").output().unwrap();
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout).contains(env!("CARGO_PKG_VERSION")));
    let bad = kernel().arg("--bogus").output().unwrap();
    assert_eq!(bad.status.code(), Some(1));
    let checked = kernel()
        .env("TSULAB_SUBSCRIPTION", "http://127.0.0.1:1/fixture-token")
        .args(["--config", "example.toml", "--check"])
        .output()
        .unwrap();
    assert!(checked.status.success());
    let output = String::from_utf8_lossy(&checked.stdout);
    assert!(output.contains("offline"));
    assert!(!output.contains("fixture-token"));
}
