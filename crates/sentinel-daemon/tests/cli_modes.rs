use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_throne-sentineld"))
        .args(args)
        .output()
        .expect("run throne-sentineld")
}

#[test]
fn print_rules_exits_zero_with_output() {
    let output = run(&["--print-rules"]);
    assert!(output.status.success());
    assert!(!output.stdout.is_empty());
}

#[cfg(target_os = "windows")]
#[test]
fn windows_no_args_prints_guidance_and_exits_zero() {
    let output = run(&[]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("throne-sentinel install"));
}

#[cfg(target_os = "windows")]
#[test]
fn windows_config_without_mode_fails_with_guidance() {
    let output = run(&["--config", r"C:\nonexistent-sentinel-test.toml"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("throne-sentinel install"));
}
