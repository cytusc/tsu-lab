use std::process::Command;

fn kernel() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tsu-lab"));
    cmd.env_remove("TSULAB_SUBSCRIPTION");
    cmd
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
