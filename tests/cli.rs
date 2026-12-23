//! CLI integration tests verifying `oriel --help`, `oriel tools`, `oriel handles`, and
//! fail-closed `oriel run` interpreter rejection (Task 4.4).

use std::process::Command;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[test]
fn cli_help_tools_handles_and_fail_closed_run() -> TestResult {
    let bin = env!("CARGO_BIN_EXE_oriel");

    // 1. `oriel --help` exits 0 and documents subcommands.
    let help = Command::new(bin).arg("--help").output()?;
    assert!(help.status.success());
    let help_out = String::from_utf8(help.stdout)?;
    assert!(help_out.contains("mcp"));
    assert!(help_out.contains("run"));
    assert!(help_out.contains("handles"));
    assert!(help_out.contains("tools"));

    // 2. `oriel tools` outputs valid JSON schema listing exactly the 6 blind-secret tools.
    let tools = Command::new(bin).arg("tools").output()?;
    assert!(tools.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&tools.stdout)?;
    let arr = parsed["tools"].as_array().ok_or("tools array missing")?;
    assert_eq!(arr.len(), 6);

    // 3. `oriel handles` returns valid JSON array (empty when no vault connected).
    let handles = Command::new(bin).arg("handles").output()?;
    assert!(handles.status.success());
    let h_val: serde_json::Value = serde_json::from_slice(&handles.stdout)?;
    assert_eq!(h_val, serde_json::json!([]));

    // 4. `oriel run` fails closed on blocked interpreters (`python3`) and non-allowlisted binaries.
    let blocked = Command::new(bin)
        .args([
            "run",
            "--env",
            "API_KEY=pk_ref:demo:token",
            "--",
            "python3",
            "-c",
            "print(1)",
        ])
        .output()?;
    assert!(!blocked.status.success());
    let stderr = String::from_utf8_lossy(&blocked.stderr);
    assert!(stderr.contains("denied or not allowlisted"));

    Ok(())
}
