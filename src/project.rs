//! `.oriel.toml` project login reference file (never contains secrets).

use std::path::{Path, PathBuf};

pub const PROJECT_FILE_NAME: &str = ".oriel.toml";

const FORBIDDEN_KEYS: &[&str] = &["secret", "password", "token", "private_key", "value"];

#[derive(Debug, thiserror::Error)]
pub enum ProjectError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid {PROJECT_FILE_NAME}: {0}")]
    Parse(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectConfig {
    pub logins: Vec<ProjectLogin>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectLogin {
    pub name: String,
    pub service: Option<String>,
    pub env_vars: Vec<String>,
    pub access: String, // "read" or "read_write"
}

impl ProjectConfig {
    /// Parses a simple `.oriel.toml` containing `[[login]]` sections.
    pub fn parse(input: &str) -> Result<Self, ProjectError> {
        let mut config = ProjectConfig { logins: Vec::new() };
        let mut current: Option<ProjectLogin> = None;
        for (idx, raw) in input.lines().enumerate() {
            let line = strip_comment(raw).trim();
            if line.is_empty() {
                continue;
            }
            if line == "[[login]]" {
                if let Some(login) = current.take() {
                    config.finish_login(login)?;
                }
                current = Some(ProjectLogin {
                    name: String::new(),
                    service: None,
                    env_vars: Vec::new(),
                    access: "read".to_string(),
                });
                continue;
            }
            let (key, value) = line.split_once('=').ok_or_else(|| {
                ProjectError::Parse(format!("line {}: expected key = value", idx + 1))
            })?;
            let key = key.trim();
            let value = value.trim();
            if FORBIDDEN_KEYS.contains(&key) {
                return Err(ProjectError::Parse(format!(
                    "line {}: key `{key}` is forbidden in {PROJECT_FILE_NAME}; store secrets in the vault",
                    idx + 1
                )));
            }
            let login = current.as_mut().ok_or_else(|| {
                ProjectError::Parse(format!("line {}: key outside [[login]]", idx + 1))
            })?;
            match key {
                "name" => login.name = parse_string(value, idx + 1)?,
                "service" => login.service = Some(parse_string(value, idx + 1)?),
                "access" => {
                    let a = parse_string(value, idx + 1)?;
                    if a != "read" && a != "read_write" {
                        return Err(ProjectError::Parse(format!(
                            "line {}: access must be \"read\" or \"read_write\"",
                            idx + 1
                        )));
                    }
                    login.access = a;
                }
                "env" => login.env_vars = parse_string_array(value, idx + 1)?,
                other => {
                    return Err(ProjectError::Parse(format!(
                        "line {}: unknown key `{other}`",
                        idx + 1
                    )));
                }
            }
        }
        if let Some(login) = current.take() {
            config.finish_login(login)?;
        }
        Ok(config)
    }

    fn finish_login(&mut self, login: ProjectLogin) -> Result<(), ProjectError> {
        if login.name.trim().is_empty() {
            return Err(ProjectError::Parse(
                "[[login]] requires a non-empty `name`".to_string(),
            ));
        }
        self.logins.push(login);
        Ok(())
    }

    /// Deterministic serialization; output never contains secrets.
    pub fn to_toml_string(&self) -> String {
        let mut out = String::from(
            "# Oriel project login references (contains no secrets; safe to commit)\n",
        );
        for login in &self.logins {
            out.push_str("\n[[login]]\n");
            out.push_str(&format!("name = \"{}\"\n", escape(&login.name)));
            if let Some(service) = &login.service {
                out.push_str(&format!("service = \"{}\"\n", escape(service)));
            }
            out.push_str(&format!("access = \"{}\"\n", escape(&login.access)));
            if !login.env_vars.is_empty() {
                let envs: Vec<String> = login
                    .env_vars
                    .iter()
                    .map(|v| format!("\"{}\"", escape(v)))
                    .collect();
                out.push_str(&format!("env = [{}]\n", envs.join(", ")));
            }
        }
        out
    }

    /// Updates an existing login by case-insensitive name, or appends it.
    pub fn upsert_login(&mut self, login: ProjectLogin) {
        if let Some(existing) = self
            .logins
            .iter_mut()
            .find(|l| l.name.eq_ignore_ascii_case(&login.name))
        {
            *existing = login;
        } else {
            self.logins.push(login);
        }
    }

    /// Walks up from `start_dir` to find `.oriel.toml`.
    pub fn load_from_dir(start_dir: &Path) -> Result<Option<(PathBuf, Self)>, ProjectError> {
        for dir in start_dir.ancestors() {
            let candidate = dir.join(PROJECT_FILE_NAME);
            if candidate.is_file() {
                let content = std::fs::read_to_string(&candidate)?;
                let config = Self::parse(&content)?;
                return Ok(Some((candidate, config)));
            }
        }
        Ok(None)
    }

    pub fn save_to_path(&self, path: &Path) -> Result<(), ProjectError> {
        std::fs::write(path, self.to_toml_string())?;
        Ok(())
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse_string(value: &str, line: usize) -> Result<String, ProjectError> {
    let bytes = value.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'"' || bytes[bytes.len() - 1] != b'"' {
        return Err(ProjectError::Parse(format!(
            "line {line}: expected quoted string"
        )));
    }
    let inner = &value[1..value.len() - 1];
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                _ => return Err(ProjectError::Parse(format!("line {line}: bad escape"))),
            }
        } else if ch == '"' {
            return Err(ProjectError::Parse(format!("line {line}: unescaped quote")));
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_string_array(value: &str, line: usize) -> Result<Vec<String>, ProjectError> {
    if !value.starts_with('[') || !value.ends_with(']') {
        return Err(ProjectError::Parse(format!("line {line}: expected array")));
    }
    let inner = value[1..value.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            current.push('\\');
            current.push(ch);
            escaped = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
                current.push('"');
                items.push(parse_string(&current, line)?);
                current.clear();
            } else {
                current.push(ch);
            }
        } else {
            match ch {
                '"' => {
                    in_quotes = true;
                    current.push('"');
                }
                ',' | ' ' | '\t' => {
                    if !current.trim().is_empty() {
                        return Err(ProjectError::Parse(format!(
                            "line {line}: expected quoted string"
                        )));
                    }
                    current.clear();
                }
                _ => current.push(ch),
            }
        }
    }
    if in_quotes || !current.trim().is_empty() {
        return Err(ProjectError::Parse(format!("line {line}: malformed array")));
    }
    Ok(items)
}

fn escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_round_trips() {
        let src = "# comment\n[[login]]\nname = \"github\"\nservice = \"github.com\"\nenv = [\"GH_TOKEN\", \"GITHUB_TOKEN\"]\n\n[[login]]\nname = \"stripe\"\naccess = \"read_write\"\n";
        let cfg = ProjectConfig::parse(src).unwrap();
        assert_eq!(cfg.logins.len(), 2);
        assert_eq!(cfg.logins[0].name, "github");
        assert_eq!(cfg.logins[0].service.as_deref(), Some("github.com"));
        assert_eq!(cfg.logins[0].env_vars, vec!["GH_TOKEN", "GITHUB_TOKEN"]);
        assert_eq!(cfg.logins[0].access, "read");
        assert_eq!(cfg.logins[1].service, None);
        assert_eq!(cfg.logins[1].access, "read_write");
        let out = cfg.to_toml_string();
        assert!(
            out.starts_with(
                "# Oriel project login references (contains no secrets; safe to commit)"
            )
        );
        assert_eq!(ProjectConfig::parse(&out).unwrap(), cfg);
    }

    #[test]
    fn rejects_secret_keys() {
        for key in FORBIDDEN_KEYS {
            let src = format!("[[login]]\nname = \"x\"\n{key} = \"hunter2\"\n");
            let err = ProjectConfig::parse(&src).unwrap_err();
            assert!(err.to_string().contains("forbidden"), "{err}");
            assert!(!err.to_string().contains("hunter2"));
        }
    }

    #[test]
    fn rejects_invalid_input() {
        assert!(ProjectConfig::parse("[[login]]\naccess = \"read\"\n").is_err());
        assert!(ProjectConfig::parse("[[login]]\nname = \"x\"\naccess = \"admin\"\n").is_err());
        assert!(ProjectConfig::parse("name = \"x\"\n").is_err());
        assert!(ProjectConfig::parse("[[login]]\nname = \"x\"\nunknown = \"y\"\n").is_err());
        assert!(ProjectConfig::parse("[[login]]\nname = \"x\"\nenv = [\"A\", \"B\"]\n").is_ok());
    }

    #[test]
    fn upsert_updates_case_insensitively_or_appends() {
        let mut cfg = ProjectConfig { logins: Vec::new() };
        cfg.upsert_login(ProjectLogin {
            name: "GitHub".to_string(),
            service: None,
            env_vars: vec![],
            access: "read".to_string(),
        });
        cfg.upsert_login(ProjectLogin {
            name: "github".to_string(),
            service: Some("github.com".to_string()),
            env_vars: vec!["GH_TOKEN".to_string()],
            access: "read_write".to_string(),
        });
        assert_eq!(cfg.logins.len(), 1);
        assert_eq!(cfg.logins[0].service.as_deref(), Some("github.com"));
        assert_eq!(cfg.logins[0].access, "read_write");
        cfg.upsert_login(ProjectLogin {
            name: "stripe".to_string(),
            service: None,
            env_vars: vec![],
            access: "read".to_string(),
        });
        assert_eq!(cfg.logins.len(), 2);
    }

    #[test]
    fn loads_from_parent_directory_and_saves() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let nested = root.join("a").join("b");
        std::fs::create_dir_all(&nested).unwrap();
        assert!(ProjectConfig::load_from_dir(&nested).unwrap().is_none());
        let cfg = ProjectConfig {
            logins: vec![ProjectLogin {
                name: "github".to_string(),
                service: Some("github.com".to_string()),
                env_vars: vec!["GH_TOKEN".to_string()],
                access: "read".to_string(),
            }],
        };
        cfg.save_to_path(&root.join(PROJECT_FILE_NAME)).unwrap();
        let (path, loaded) = ProjectConfig::load_from_dir(&nested).unwrap().unwrap();
        assert_eq!(path, root.join(PROJECT_FILE_NAME));
        assert_eq!(loaded, cfg);
    }
}
