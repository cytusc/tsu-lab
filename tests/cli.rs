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
fn managed_adapter_skips_unselected_ipv6_nodes() {
    let path = std::env::temp_dir().join(format!("tsulab-{}-ipv6.toml", std::process::id()));
    let raw = r#"
mode = "adapter"
managed-adapter = true
nodes = ["tsubasa://fixture@[::1]:443", "tsubasa://fixture@127.0.0.1:443"]
managed-names = ["fixture-v6", "fixture-v4"]
"#;
    let check = |raw: &str| {
        std::fs::write(&path, raw).unwrap();
        kernel()
            .arg("--config")
            .arg(&path)
            .arg("--check")
            .output()
            .unwrap()
    };
    let mixed = check(raw);
    let selected_v6 = check(&format!("{raw}active = \"fixture-v6\"\n"));
    let proxy = check(&raw.replace("\"adapter\"\nmanaged-adapter = true", "\"proxy\""));
    std::fs::remove_file(path).unwrap();
    assert!(mixed.status.success());
    assert!(String::from_utf8_lossy(&mixed.stdout).contains("\"tsubasa\": 1"));
    assert!(!selected_v6.status.success());
    assert!(String::from_utf8_lossy(&selected_v6.stderr).contains("active node requires an IPv4"));
    assert!(proxy.status.success());
    assert!(String::from_utf8_lossy(&proxy.stdout).contains("\"tsubasa\": 2"));
}

#[test]
fn tsui_managed_config_accepts_large_mixed_subscription() {
    let path = std::env::temp_dir().join(format!("tsulab-{}-large.toml", std::process::id()));
    let names: Vec<_> = (0..4096).map(|i| format!("fixture-{i}")).collect();
    let entries: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let scheme = if i % 2 == 0 { "tsubasa" } else { "trojan" };
            format!("{scheme}://fixture@127.0.0.1:443#{name}")
        })
        .collect();
    let raw = format!(
        "mode = \"proxy\"\nactive = \"fixture-4095\"\nnodes = {}\nmanaged-names = {}\n",
        serde_json::to_string(&entries).unwrap(),
        serde_json::to_string(&names).unwrap(),
    );
    std::fs::write(&path, raw).unwrap();
    let output = kernel()
        .arg("--config")
        .arg(&path)
        .arg("--check")
        .output()
        .unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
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
fn active_direct_passes_offline_startup_validation() {
    let path = std::env::temp_dir().join(format!("tsulab-{}-direct.toml", std::process::id()));
    let raw = "mode='proxy'\nactive='direct'\nnodes=['socks5://127.0.0.1:1080#fixture']\n[names]\nenabled=false\n[route]\ndomestic='none'\n";
    for (active, valid) in [("direct", true), ("missing", false)] {
        std::fs::write(
            &path,
            raw.replace("active='direct'", &format!("active='{active}'")),
        )
        .unwrap();
        let checked = kernel()
            .arg("--config")
            .arg(&path)
            .arg("--check")
            .output()
            .unwrap();
        assert_eq!(
            checked.status.success(),
            valid,
            "{}",
            String::from_utf8_lossy(&checked.stderr)
        );
    }
    std::fs::remove_file(path).unwrap();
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
