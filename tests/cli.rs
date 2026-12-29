//! CLI integration tests verifying `oriel --help`, `oriel tools`, `oriel doctor`,
//! `oriel status`, and `oriel mcp --transport stdio`.

use std::{
    io::Write,
    process::{Command, Stdio},
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[test]
fn cli_help_tools_doctor_status_and_mcp_stdio() -> TestResult {
    let bin = env!("CARGO_BIN_EXE_oriel");
    let tmp = tempfile::tempdir()?;

    // 1. `oriel --help` exits 0 and documents v0.2 subcommands.
    let help = Command::new(bin).arg("--help").output()?;
    assert!(help.status.success());
    let help_out = String::from_utf8(help.stdout)?;
    for sub in ["link", "status", "doctor", "use", "run", "mcp", "tools"] {
        assert!(help_out.contains(sub), "missing `{sub}` in --help");
    }

    // 2. `oriel tools` outputs valid JSON schema listing strictly the 3 blind-holder MCP tools.
    let tools = Command::new(bin).arg("tools").output()?;
    assert!(tools.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&tools.stdout)?;
    let arr = parsed["tools"].as_array().ok_or("tools array missing")?;
    let names: Vec<&str> = arr.iter().filter_map(|t| t["name"].as_str()).collect();
    assert_eq!(names, vec!["find_logins", "ask_access", "agent_status"]);

    // 3. `oriel doctor --json` outputs structured isolation verdict.
    let doc = Command::new(bin).args(["doctor", "--json"]).output()?;
    assert!(doc.status.success());
    let doc_json: serde_json::Value = serde_json::from_slice(&doc.stdout)?;
    assert!(doc_json["verdict"].is_string());

    // 4. `oriel status` works cleanly when unpaired.
    let st = Command::new(bin)
        .arg("status")
        .env("XDG_CONFIG_HOME", tmp.path())
        .output()?;
    assert!(st.status.success());
    let st_out = String::from_utf8(st.stdout)?;
    assert!(st_out.contains("Paired holders: 0"));

    // 5. `oriel mcp --transport stdio` speaks JSON-RPC 2.0 over stdio with the 3 live tools.
    let mut child = Command::new(bin)
        .args(["mcp", "--transport", "stdio"])
        .env("XDG_CONFIG_HOME", tmp.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )?;
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#)?;
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"agent_status","arguments":{{}}}}}}"#
        )?;
    }
    let output = child.wait_with_output()?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3, "expected 3 JSON-RPC replies, got: {stdout}");

    let init_resp: serde_json::Value = serde_json::from_str(lines[0])?;
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "oriel");

    let list_resp: serde_json::Value = serde_json::from_str(lines[1])?;
    let mcp_names: Vec<&str> = list_resp["result"]["tools"]
        .as_array()
        .ok_or("missing tools")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(mcp_names, vec!["find_logins", "ask_access", "agent_status"]);

    let status_resp: serde_json::Value = serde_json::from_str(lines[2])?;
    assert_eq!(status_resp["result"]["isError"], false);
    assert_eq!(status_resp["result"]["structuredContent"]["paired"], false);

    Ok(())
}
