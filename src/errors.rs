//! User-facing, actionable errors for agent refusals and failures.

/// Every agent refusal/failure with plain-language explanation and next step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionableError {
    NoHolderReachable {
        offline_holders: Vec<String>,
    },
    ApprovalTimedOut {
        login: String,
    },
    ApprovalDenied {
        login: String,
    },
    AccessInsufficient {
        login: String,
        required: String,
    },
    HostNotAllowed {
        login: String,
        host: String,
    },
    HolderLocked,
    HolderStopped,
    TlsCertIgnored {
        program: String,
        base_url_env: Option<String>,
    },
    RateLimited,
    NotPaired,
}

impl ActionableError {
    /// What happened, in one sentence.
    pub fn what_happened(&self) -> String {
        match self {
            Self::NoHolderReachable { offline_holders } => {
                if offline_holders.is_empty() {
                    "No device holding your secrets is currently reachable.".to_string()
                } else {
                    format!(
                        "No device holding your secrets is reachable (offline: {}).",
                        offline_holders.join(", ")
                    )
                }
            }
            Self::ApprovalTimedOut { login } => {
                format!("The approval request for login `{login}` timed out.")
            }
            Self::ApprovalDenied { login } => {
                format!("The approval request for login `{login}` was denied.")
            }
            Self::AccessInsufficient { login, required } => {
                format!("Login `{login}` does not grant the required access `{required}`.")
            }
            Self::HostNotAllowed { login, host } => {
                format!("Login `{login}` is not allowed to be used on host `{host}`.")
            }
            Self::HolderLocked => "The device holding your secrets is locked.".to_string(),
            Self::HolderStopped => "The Oriel holder on your device is not running.".to_string(),
            Self::TlsCertIgnored { program, .. } => {
                format!("`{program}` is ignoring the configured Oriel TLS certificate.")
            }
            Self::RateLimited => "Too many requests were made in a short period.".to_string(),
            Self::NotPaired => "This device is not paired with your Oriel vault.".to_string(),
        }
    }

    /// What the user can do to fix it.
    pub fn what_helps(&self) -> String {
        match self {
            Self::NoHolderReachable { .. } => {
                "Unlock your vault on a paired device, make sure it is online, then retry."
                    .to_string()
            }
            Self::ApprovalTimedOut { login } => {
                format!(
                    "Retry and approve the prompt for `{login}` on your device before it expires."
                )
            }
            Self::ApprovalDenied { login } => {
                format!("Ask the approver to allow `{login}` on your device, then retry.")
            }
            Self::AccessInsufficient { login, .. } => {
                format!("Run `oriel use {login} --access read_write` or update the project access.")
            }
            Self::HostNotAllowed { login, host } => {
                format!(
                    "Add `{host}` to the allowed hosts for `{login}` on your device, then retry."
                )
            }
            Self::HolderLocked => {
                "Unlock the vault on your device with your OS biometric or passphrase, then retry."
                    .to_string()
            }
            Self::HolderStopped => {
                "Start the Oriel desktop app or holder service on your device, then retry."
                    .to_string()
            }
            Self::TlsCertIgnored {
                program,
                base_url_env,
            } => match base_url_env {
                Some(var) => format!(
                    "Point `{program}` at the Oriel proxy via `{var}` or trust the Oriel TLS certificate."
                ),
                None => format!("Configure `{program}` to trust the Oriel TLS certificate."),
            },
            Self::RateLimited => "Wait a moment and retry.".to_string(),
            Self::NotPaired => {
                "Run `oriel link` and complete pairing with your vault, then retry.".to_string()
            }
        }
    }
}

impl std::fmt::Display for ActionableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}\nTry: {}", self.what_happened(), self.what_helps())
    }
}

impl std::error::Error for ActionableError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_variants() -> Vec<ActionableError> {
        vec![
            ActionableError::NoHolderReachable {
                offline_holders: vec![],
            },
            ActionableError::NoHolderReachable {
                offline_holders: vec!["laptop".to_string(), "phone".to_string()],
            },
            ActionableError::ApprovalTimedOut {
                login: "github".to_string(),
            },
            ActionableError::ApprovalDenied {
                login: "github".to_string(),
            },
            ActionableError::AccessInsufficient {
                login: "github".to_string(),
                required: "read_write".to_string(),
            },
            ActionableError::HostNotAllowed {
                login: "github".to_string(),
                host: "github.com".to_string(),
            },
            ActionableError::HolderLocked,
            ActionableError::HolderStopped,
            ActionableError::TlsCertIgnored {
                program: "git".to_string(),
                base_url_env: Some("ORIEL_BASE_URL".to_string()),
            },
            ActionableError::TlsCertIgnored {
                program: "curl".to_string(),
                base_url_env: None,
            },
            ActionableError::RateLimited,
            ActionableError::NotPaired,
        ]
    }

    #[test]
    fn every_variant_has_explanation_and_help() {
        for err in all_variants() {
            let happened = err.what_happened();
            let helps = err.what_helps();
            assert!(
                !happened.trim().is_empty(),
                "empty what_happened for {err:?}"
            );
            assert!(!helps.trim().is_empty(), "empty what_helps for {err:?}");
            let displayed = err.to_string();
            assert!(displayed.contains(&happened));
            assert!(displayed.contains(&helps));
            assert!(displayed.contains("Try:"));
        }
    }

    #[test]
    fn does_not_echo_secret_values() {
        let secret = "s3cr3t-value-should-never-appear";
        let err = ActionableError::ApprovalDenied {
            login: "github".to_string(),
        };
        let text = format!("{} {}", err.what_happened(), err.what_helps());
        assert!(!text.contains(secret));
        // None of the variants carry secret material fields at all.
        for err in all_variants() {
            let text = format!("{err} {err:?}");
            assert!(!text.contains("password"));
            assert!(!text.contains("private_key"));
        }
    }
}
