//! Programmatic CDP Blind-Fill Helper (Task 5.2).
//!
//! Builds a strictly secret-free CDP execution plan for typing a secret into a
//! password field, while refusing insecure origins and defining the CDP methods
//! an agent sharing a proxy must never call during the fill lock.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdpFillOutcome {
    pub origin: String,
    pub fields: Vec<String>,
    pub submitted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CdpFillError {
    #[error("page origin '{page_origin}' does not match any approved host")]
    OriginMismatch { page_origin: String },
    #[error("insecure non-HTTPS origin '{page_origin}' is refused")]
    InsecureOrigin { page_origin: String },
    #[error("CDP command '{method}' is blocked during blind-fill observation lock")]
    BlockedDuringFill { method: String },
}

/// Validate `page_url` against `allowed_hosts` and return its normalized origin.
pub fn verify_cdp_origin(page_url: &str, allowed_hosts: &[String]) -> Result<String, CdpFillError> {
    let url = Url::parse(page_url).map_err(|_| CdpFillError::InsecureOrigin {
        page_origin: page_url.to_owned(),
    })?;
    let host = url.host_str().ok_or_else(|| CdpFillError::InsecureOrigin {
        page_origin: page_url.to_owned(),
    })?;
    let is_local = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1";
    let scheme = url.scheme();
    if !(scheme == "https" || (scheme == "http" && is_local)) {
        return Err(CdpFillError::InsecureOrigin {
            page_origin: page_url.to_owned(),
        });
    }
    let host_matches = allowed_hosts.iter().any(|allowed| {
        let allowed = allowed.trim().trim_end_matches('.').to_ascii_lowercase();
        let norm_host = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(suffix) = allowed.strip_prefix("*.") {
            // Never allow wildcarding a public suffix (e.g. `*.com`, `*.co.uk`, `*.github.io`).
            if oriel_domain::uri::registrable_domain(suffix).is_none() {
                return false;
            }
            norm_host
                .strip_suffix(&format!(".{suffix}"))
                .is_some_and(|prefix| !prefix.is_empty())
        } else {
            allowed == norm_host
        }
    });
    if !host_matches {
        return Err(CdpFillError::OriginMismatch {
            page_origin: page_url.to_owned(),
        });
    }
    Ok(url.origin().ascii_serialization())
}

/// CDP methods that must be rejected while the blind-fill observation lock is active.
pub fn is_blocked_agent_cdp_method_during_fill(method: &str) -> bool {
    method.starts_with("Network.")
        || method.starts_with("Fetch.")
        || method.starts_with("Runtime.")
        || method.starts_with("Debugger.")
        || method.starts_with("Input.")
        || method.starts_with("Log.")
        || method.starts_with("Console.")
        || method.starts_with("Accessibility.")
        || matches!(
            method,
            "DOM.getAttributes" | "DOM.getOuterHTML" | "Page.captureScreenshot"
        )
}

/// JavaScript readback shield: DOM scrapers reading `.value` on a password input
/// see a redaction marker; only trusted form submission observes the real value.
pub fn password_readback_shield_script() -> &'static str {
    r#"(function(){
  const desc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
  if (!desc || !desc.get || !desc.set) return;
  let submitting = false;
  document.addEventListener('submit', function(e){ if (!e || !e.isTrusted) return; submitting = true; setTimeout(function(){ submitting = false; }, 0); }, true);
  Object.defineProperty(HTMLInputElement.prototype, 'value', {
    configurable: false,
    enumerable: desc.enumerable,
    get: function(){
      if (this && this.type === 'password' && !submitting) return '\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022[REDACTED]';
      return desc.get.call(this);
    },
    set: function(v){ desc.set.call(this, v); }
  });
})();"#
}

/// Ordered `Input.dispatchKeyEvent` (`keyDown` + `keyUp`) commands per character.
pub fn build_key_dispatch_commands(secret: &str) -> Vec<Value> {
    let mut commands = Vec::new();
    for ch in secret.chars() {
        let text = ch.to_string();
        commands.push(json!({
            "method": "Input.dispatchKeyEvent",
            "params": { "type": "keyDown", "key": text, "text": text, "unmodifiedText": text }
        }));
        commands.push(json!({
            "method": "Input.dispatchKeyEvent",
            "params": { "type": "keyUp", "key": text }
        }));
    }
    commands
}

/// Build the ordered, secret-free CDP plan for a blind fill.
pub fn execute_blind_cdp_plan(
    page_url: &str,
    allowed_hosts: &[String],
    field_names: &[&str],
    submit: bool,
) -> Result<(Vec<String>, CdpFillOutcome), CdpFillError> {
    let origin = verify_cdp_origin(page_url, allowed_hosts)?;
    let mut steps = vec![
        "Network.disable".to_owned(),
        "Runtime.disable".to_owned(),
        "Page.addScriptToEvaluateOnNewDocument".to_owned(),
        "Input.dispatchKeyEvent".to_owned(),
    ];
    if submit {
        steps.push("submit".to_owned());
    }
    let outcome = CdpFillOutcome {
        origin,
        fields: field_names.iter().map(|f| (*f).to_owned()).collect(),
        submitted: submit,
    };
    Ok((steps, outcome))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn hosts() -> Vec<String> {
        vec!["login.example.com".to_owned(), "*.example.org".to_owned()]
    }

    #[test]
    fn matching_https_origin_succeeds() {
        let origin = verify_cdp_origin("https://login.example.com/signin?x=1", &hosts()).unwrap();
        assert_eq!(origin, "https://login.example.com");
        let sub = verify_cdp_origin("https://app.example.org:8443/a", &hosts()).unwrap();
        assert_eq!(sub, "https://app.example.org:8443");
    }

    #[test]
    fn wrong_origin_is_rejected() {
        let err = verify_cdp_origin("https://evil.example.net/login", &hosts()).unwrap_err();
        assert_eq!(
            err,
            CdpFillError::OriginMismatch {
                page_origin: "https://evil.example.net/login".to_owned()
            }
        );
    }

    #[test]
    fn plain_http_public_host_is_refused() {
        let err = verify_cdp_origin("http://login.example.com/", &hosts()).unwrap_err();
        assert_eq!(
            err,
            CdpFillError::InsecureOrigin {
                page_origin: "http://login.example.com/".to_owned()
            }
        );
        let local =
            verify_cdp_origin("http://localhost:3000/login", &["localhost".to_owned()]).unwrap();
        assert_eq!(local, "http://localhost:3000");
    }

    #[test]
    fn fill_lock_blocks_sniffing_methods() {
        for method in [
            "Network.enable",
            "Runtime.evaluate",
            "Page.captureScreenshot",
            "Debugger.enable",
            "DOM.getAttributes",
            "DOM.getOuterHTML",
            "Input.dispatchKeyEvent",
        ] {
            assert!(is_blocked_agent_cdp_method_during_fill(method), "{method}");
        }
        assert!(!is_blocked_agent_cdp_method_during_fill("Page.navigate"));
        assert!(!is_blocked_agent_cdp_method_during_fill("DOM.getDocument"));
    }

    #[test]
    fn key_dispatch_emits_down_and_up_per_char() {
        let cmds = build_key_dispatch_commands("abc");
        assert_eq!(cmds.len(), 6);
        assert_eq!(cmds[0]["params"]["type"], "keyDown");
        assert_eq!(cmds[1]["params"]["type"], "keyUp");
        assert!(cmds.iter().all(|c| c["method"] == "Input.dispatchKeyEvent"));
    }

    #[test]
    fn outcome_json_never_contains_secret() {
        let secret = "hunter2-super-secret";
        let (_steps, outcome) = execute_blind_cdp_plan(
            "https://login.example.com/login",
            &hosts(),
            &["password"],
            true,
        )
        .unwrap();
        assert!(outcome.submitted);
        assert_eq!(outcome.fields, vec!["password".to_owned()]);
        let encoded = serde_json::to_string(&outcome).unwrap();
        assert!(!encoded.contains(secret));
        assert!(!encoded.contains("hunter2"));
    }

    #[test]
    fn plan_checks_origin_before_commands() {
        let err = execute_blind_cdp_plan("https://evil.test/", &hosts(), &["password"], true)
            .unwrap_err();
        assert!(matches!(err, CdpFillError::OriginMismatch { .. }));
        let (steps, _) =
            execute_blind_cdp_plan("https://login.example.com/", &hosts(), &["password"], false)
                .unwrap();
        assert_eq!(steps[0], "Network.disable");
        assert!(!steps.contains(&"submit".to_owned()));
    }
}
