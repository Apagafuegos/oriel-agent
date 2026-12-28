//! `oriel doctor` — cross-platform host privilege audit.

use std::fmt;
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationVerdict {
    KernelIsolated,
    CotBlindOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PrivilegeObservation {
    pub os: String,
    pub current_user: String,
    pub is_root_or_admin: bool,
    pub has_sudo: bool,
    pub privileged_groups: Vec<String>,
    pub same_uid_as_broker: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DoctorReport {
    pub verdict: IsolationVerdict,
    pub observation: PrivilegeObservation,
    pub warnings: Vec<String>,
    pub recommendations: Vec<String>,
}

/// Pure, deterministic isolation evaluator.
pub fn evaluate_isolation(obs: PrivilegeObservation) -> DoctorReport {
    let mut warnings = Vec::new();
    let mut recommendations = Vec::new();

    if obs.is_root_or_admin {
        warnings.push(format!(
            "current user '{}' is root/administrator",
            obs.current_user
        ));
    }
    if obs.has_sudo {
        warnings.push(format!(
            "current user '{}' can escalate privileges via sudo",
            obs.current_user
        ));
    }
    for group in &obs.privileged_groups {
        warnings.push(format!(
            "current user belongs to root-equivalent group '{group}'"
        ));
    }
    if obs.same_uid_as_broker {
        warnings.push(
            "current user shares a UID with the local broker process; the broker can be signalled or inspected".to_string(),
        );
    }

    let verdict = if warnings.is_empty() {
        IsolationVerdict::KernelIsolated
    } else {
        recommendations.push(
            "Use Mode 1 (Device/Phone Holder) for root-proof secret isolation, or run agents as a non-privileged user in a container/VM.".to_string(),
        );
        IsolationVerdict::CotBlindOnly
    };

    if verdict == IsolationVerdict::KernelIsolated {
        recommendations.push(
            "Host privileges look clean; kernel isolation is intact for local agents.".to_string(),
        );
    }

    DoctorReport {
        verdict,
        observation: obs,
        warnings,
        recommendations,
    }
}

/// Inspect the live OS without `unsafe` and evaluate isolation.
pub fn run_doctor(broker_uid: Option<u32>) -> DoctorReport {
    let mut obs = PrivilegeObservation {
        os: std::env::consts::OS.to_string(),
        current_user: String::new(),
        is_root_or_admin: false,
        has_sudo: false,
        privileged_groups: Vec::new(),
        same_uid_as_broker: false,
    };
    let uid = platform_probe(&mut obs);
    if let (Some(b), Some(u)) = (broker_uid, uid) {
        obs.same_uid_as_broker = b == u;
    }
    evaluate_isolation(obs)
}

fn cmd_output(program: &str, args: &[&str]) -> Option<String> {
    Command::new(program)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

fn sudo_available() -> bool {
    Command::new("sudo")
        .args(["-n", "-l"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn platform_probe(obs: &mut PrivilegeObservation) -> Option<u32> {
    let uid: Option<u32> = cmd_output("id", &["-u"]).and_then(|s| s.trim().parse().ok());
    obs.current_user = cmd_output("id", &["-un"])
        .unwrap_or_default()
        .trim()
        .to_string();
    let groups = cmd_output("id", &["-Gn"]).unwrap_or_default();
    obs.privileged_groups = groups
        .split_whitespace()
        .filter(|g| matches!(*g, "sudo" | "wheel" | "docker" | "lxd" | "libvirt"))
        .map(str::to_string)
        .collect();
    obs.is_root_or_admin = uid == Some(0);
    obs.has_sudo = sudo_available();
    uid
}

#[cfg(target_os = "macos")]
fn platform_probe(obs: &mut PrivilegeObservation) -> Option<u32> {
    let uid: Option<u32> = cmd_output("id", &["-u"]).and_then(|s| s.trim().parse().ok());
    obs.current_user = cmd_output("id", &["-un"])
        .unwrap_or_default()
        .trim()
        .to_string();
    let groups = cmd_output("id", &["-Gn"]).unwrap_or_default();
    obs.privileged_groups = groups
        .split_whitespace()
        .filter(|g| matches!(*g, "admin" | "wheel"))
        .map(str::to_string)
        .collect();
    obs.is_root_or_admin = uid == Some(0);
    obs.has_sudo = sudo_available();
    uid
}

#[cfg(target_os = "windows")]
fn platform_probe(obs: &mut PrivilegeObservation) -> Option<u32> {
    obs.current_user = cmd_output("whoami", &[])
        .unwrap_or_default()
        .trim()
        .to_string();
    let groups = cmd_output("whoami", &["/groups"]).unwrap_or_default();
    if groups.contains("S-1-5-32-544") {
        obs.is_root_or_admin = true;
        obs.privileged_groups.push("Administrators".to_string());
    }
    None
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn platform_probe(obs: &mut PrivilegeObservation) -> Option<u32> {
    obs.current_user = std::env::var("USER").unwrap_or_else(|_| "unknown".to_string());
    None
}

impl fmt::Display for DoctorReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let verdict = match self.verdict {
            IsolationVerdict::KernelIsolated => "Kernel-Isolated",
            IsolationVerdict::CotBlindOnly => "CoT-Blind Only",
        };
        writeln!(f, "Isolation verdict: {verdict}")?;
        writeln!(
            f,
            "  OS: {} | user: {} | root/admin: {} | sudo: {} | broker-shared-uid: {}",
            self.observation.os,
            self.observation.current_user,
            self.observation.is_root_or_admin,
            self.observation.has_sudo,
            self.observation.same_uid_as_broker
        )?;
        if !self.observation.privileged_groups.is_empty() {
            writeln!(
                f,
                "  privileged groups: {}",
                self.observation.privileged_groups.join(", ")
            )?;
        }
        for w in &self.warnings {
            writeln!(f, "Warning: {w}")?;
        }
        for r in &self.recommendations {
            writeln!(f, "Recommendation: {r}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn obs(os: &str, groups: &[&str]) -> PrivilegeObservation {
        PrivilegeObservation {
            os: os.to_string(),
            current_user: "alice".to_string(),
            is_root_or_admin: false,
            has_sudo: false,
            privileged_groups: groups.iter().map(|s| s.to_string()).collect(),
            same_uid_as_broker: false,
        }
    }

    #[test]
    fn linux_sudo_and_docker_groups_are_cot_blind() {
        for g in ["sudo", "docker", "lxd"] {
            let r = evaluate_isolation(obs("linux", &[g]));
            assert_eq!(r.verdict, IsolationVerdict::CotBlindOnly);
            assert!(!r.warnings.is_empty());
            assert!(!r.recommendations.is_empty());
        }
    }

    #[test]
    fn same_uid_as_broker_is_cot_blind() {
        let mut o = obs("linux", &[]);
        o.same_uid_as_broker = true;
        let r = evaluate_isolation(o);
        assert_eq!(r.verdict, IsolationVerdict::CotBlindOnly);
        assert!(r.warnings.iter().any(|w| w.contains("UID")));
    }

    #[test]
    fn clean_linux_user_is_kernel_isolated() {
        let r = evaluate_isolation(obs("linux", &[]));
        assert_eq!(r.verdict, IsolationVerdict::KernelIsolated);
        assert!(r.warnings.is_empty());
    }

    #[test]
    fn windows_administrators_is_cot_blind() {
        let mut o = obs("windows", &["Administrators"]);
        o.is_root_or_admin = true;
        let r = evaluate_isolation(o);
        assert_eq!(r.verdict, IsolationVerdict::CotBlindOnly);
    }

    #[test]
    fn macos_non_admin_is_kernel_isolated() {
        let r = evaluate_isolation(obs("macos", &[]));
        assert_eq!(r.verdict, IsolationVerdict::KernelIsolated);
        assert!(r.to_string().contains("Kernel-Isolated"));
    }
}
