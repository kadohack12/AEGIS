//! Zero-configuration loading: `.env`, then `~/.config/aegis/config.toml`.
//!
//! A tool that asks for six exported variables before its first request is a
//! tool people stop using. This module loads a small TOML file (and an optional
//! `.env` in the working directory) into the process environment, **without
//! ever overriding a variable that is already set**: an explicit `export` in
//! the shell always wins over a file, which is what an operator expects.
//!
//! Nothing here logs a secret. [`Loaded::describe`] says which file was read and
//! whether a key was found, never the key itself.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

/// Environment variables the model client reads.
const LLM_KEYS: [&str; 7] = [
    "AEGIS_LLM_PROVIDER",
    "AEGIS_LLM_MODEL",
    "AEGIS_LLM_API_KEY",
    "AEGIS_LLM_BASE_URL",
    "AEGIS_LLM_MAX_TOKENS",
    "AEGIS_LLM_TEMPERATURE",
    "AEGIS_LLM_TIMEOUT_SECS",
];

/// The TOML document.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    #[serde(default)]
    pub llm: Option<LlmSection>,
    #[serde(default)]
    pub defaults: Option<DefaultsSection>,
    #[serde(default)]
    pub sandbox: Option<SandboxSection>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmSection {
    pub provider: Option<String>,
    pub model: Option<String>,
    /// Inline key. Prefer `api_key_env` so the key never lands in a file that
    /// gets committed by accident.
    pub api_key: Option<String>,
    /// Name of the variable that holds the key, e.g. `GROQ_API`.
    pub api_key_env: Option<String>,
    pub base_url: Option<String>,
    pub max_tokens: Option<u32>,
    pub temperature: Option<f32>,
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultsSection {
    pub mode: Option<String>,
    pub max_steps: Option<usize>,
    pub listen: Option<String>,
    pub audit_log: Option<String>,
    pub approval_timeout: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxSection {
    pub url: Option<String>,
    pub token: Option<String>,
    pub token_env: Option<String>,
}

/// What was loaded, for `aegis doctor` and the banner.
#[derive(Debug, Default, Clone)]
pub struct Loaded {
    pub env_file: Option<PathBuf>,
    pub config_file: Option<PathBuf>,
    /// Variables actually set by this loader (never their values).
    pub applied: Vec<String>,
    pub key_present: bool,
}

impl Loaded {
    #[must_use]
    pub fn describe(&self) -> String {
        match &self.config_file {
            Some(path) => format!(
                "{} ({} variable(s) filled{})",
                path.display(),
                self.applied.len(),
                if self.key_present {
                    ", key present"
                } else {
                    ""
                }
            ),
            None => "no config file (environment only)".to_owned(),
        }
    }
}

/// Loads `.env` from the working directory and the config file, if any.
///
/// `override_path` comes from `--config`. `AEGIS_CONFIG` is honoured too, so a
/// CI job can point at a fixture.
pub fn load(override_path: Option<&Path>) -> Result<Loaded> {
    let mut loaded = Loaded::default();

    let env_file = PathBuf::from(".env");
    if env_file.is_file() {
        let pairs = parse_env_file(&env_file)?;
        let mut applied = Vec::new();
        for (key, value) in pairs {
            if std::env::var_os(&key).is_none() {
                std::env::set_var(&key, &value);
                applied.push(key);
            }
        }
        loaded.applied.extend(applied);
        loaded.env_file = Some(env_file);
    }

    let config_path = override_path
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os("AEGIS_CONFIG").map(PathBuf::from))
        .or_else(default_path);
    let Some(path) = config_path.filter(|path| path.is_file()) else {
        loaded.key_present = std::env::var_os("AEGIS_LLM_API_KEY").is_some();
        return Ok(loaded);
    };

    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("reading the config file {}", path.display()))?;
    let config: FileConfig =
        toml::from_str(&text).with_context(|| format!("parsing {} as TOML", path.display()))?;

    let mut applied = Vec::new();
    if let Some(llm) = &config.llm {
        apply(&mut applied, "AEGIS_LLM_PROVIDER", llm.provider.clone());
        apply(&mut applied, "AEGIS_LLM_MODEL", llm.model.clone());
        apply(&mut applied, "AEGIS_LLM_BASE_URL", llm.base_url.clone());
        apply(
            &mut applied,
            "AEGIS_LLM_MAX_TOKENS",
            llm.max_tokens.map(|value| value.to_string()),
        );
        apply(
            &mut applied,
            "AEGIS_LLM_TEMPERATURE",
            llm.temperature.map(|value| value.to_string()),
        );
        apply(
            &mut applied,
            "AEGIS_LLM_TIMEOUT_SECS",
            llm.timeout_secs.map(|value| value.to_string()),
        );
        // An inline key is used as-is; `api_key_env` is resolved first so a
        // key exported in the shell always wins.
        let key = match (&llm.api_key_env, &llm.api_key) {
            (Some(variable), _) => std::env::var(variable).ok(),
            (None, Some(inline)) => Some(inline.clone()),
            (None, None) => None,
        };
        apply(&mut applied, "AEGIS_LLM_API_KEY", key);
    }
    if let Some(defaults) = &config.defaults {
        apply(&mut applied, "AEGIS_DEFAULT_MODE", defaults.mode.clone());
        apply(
            &mut applied,
            "AEGIS_MAX_STEPS",
            defaults.max_steps.map(|value| value.to_string()),
        );
        apply(&mut applied, "AEGIS_UI_LISTEN", defaults.listen.clone());
        apply(&mut applied, "AEGIS_AUDIT_LOG", defaults.audit_log.clone());
        apply(
            &mut applied,
            "AEGIS_APPROVAL_TIMEOUT",
            defaults.approval_timeout.map(|value| value.to_string()),
        );
    }
    if let Some(sandbox) = &config.sandbox {
        apply(&mut applied, "AEGIS_SANDBOX_URL", sandbox.url.clone());
        let token = match (&sandbox.token_env, &sandbox.token) {
            (Some(variable), _) => std::env::var(variable).ok(),
            (None, Some(inline)) => Some(inline.clone()),
            (None, None) => None,
        };
        apply(&mut applied, "AEGIS_SANDBOX_TOKEN", token);
    }

    loaded.applied.extend(applied);
    loaded.key_present = std::env::var_os("AEGIS_LLM_API_KEY").is_some();
    loaded.config_file = Some(path);
    Ok(loaded)
}

fn apply(applied: &mut Vec<String>, key: &str, value: Option<String>) {
    let Some(value) = value.filter(|value| !value.trim().is_empty()) else {
        return;
    };
    if std::env::var_os(key).is_none() {
        std::env::set_var(key, value);
        applied.push(key.to_owned());
    }
}

/// `$XDG_CONFIG_HOME/aegis/config.toml`, or `~/.config/aegis/config.toml`.
#[must_use]
pub fn default_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        return Some(PathBuf::from(xdg).join("aegis").join("config.toml"));
    }
    std::env::var_os("HOME").map(|home| {
        PathBuf::from(home)
            .join(".config")
            .join("aegis")
            .join("config.toml")
    })
}

/// A minimal `.env` reader: `KEY=value`, `#` comments, optional quotes.
fn parse_env_file(path: &Path) -> Result<Vec<(String, String)>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut pairs = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            anyhow::bail!(
                "{}:{}: expected KEY=value, got `{line}`",
                path.display(),
                index + 1
            );
        };
        let key = key.trim();
        if !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            anyhow::bail!(
                "{}:{}: invalid variable name `{key}`",
                path.display(),
                index + 1
            );
        }
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
            .or_else(|| {
                value
                    .strip_prefix('\'')
                    .and_then(|rest| rest.strip_suffix('\''))
            })
            .unwrap_or(value);
        pairs.push((key.to_owned(), value.to_owned()));
    }
    Ok(pairs)
}

/// Which model variables are still missing, for `aegis doctor`.
#[must_use]
pub fn missing_llm_variables() -> Vec<&'static str> {
    LLM_KEYS
        .iter()
        .filter(|key| {
            // A key is optional for a local Ollama, so only report what the
            // client would actually refuse to start without.
            !matches!(
                **key,
                "AEGIS_LLM_API_KEY"
                    | "AEGIS_LLM_BASE_URL"
                    | "AEGIS_LLM_MAX_TOKENS"
                    | "AEGIS_LLM_TEMPERATURE"
                    | "AEGIS_LLM_TIMEOUT_SECS"
            ) && std::env::var_os(key).is_none()
        })
        .copied()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, text: &str) {
        std::fs::write(path, text).expect("write");
    }

    #[test]
    fn a_minimal_file_is_parsed() {
        let config: FileConfig = toml::from_str(
            r#"
[llm]
provider = "groq"
model = "llama-3.3-70b-versatile"
api_key_env = "GROQ_API"
max_tokens = 2048

[sandbox]
url = "http://127.0.0.1:8789"

[defaults]
mode = "lab"
max_steps = 20
"#,
        )
        .expect("valid");
        let llm = config.llm.expect("llm section");
        assert_eq!(llm.provider.as_deref(), Some("groq"));
        assert_eq!(llm.api_key_env.as_deref(), Some("GROQ_API"));
        assert_eq!(
            config.sandbox.expect("sandbox").url.unwrap(),
            "http://127.0.0.1:8789"
        );
        assert_eq!(config.defaults.expect("defaults").max_steps, Some(20));
    }

    #[test]
    fn an_unknown_key_is_reported_instead_of_ignored() {
        let error = toml::from_str::<FileConfig>(
            r#"
[llm]
provider = "openai"
modle = "typo"
"#,
        )
        .expect_err("typo must be refused");
        assert!(error.to_string().contains("modle"));
    }

    #[test]
    fn a_dot_env_file_is_read_and_quotes_stripped() {
        let dir = std::env::temp_dir().join(format!("aegis-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join(".env");
        write(
            &path,
            "# comment\nAEGIS_TEST_QUOTED=\"hello world\"\nAEGIS_TEST_PLAIN=42\n",
        );
        let pairs = parse_env_file(&path).expect("parsed");
        assert_eq!(
            pairs,
            vec![
                ("AEGIS_TEST_QUOTED".to_owned(), "hello world".to_owned()),
                ("AEGIS_TEST_PLAIN".to_owned(), "42".to_owned()),
            ]
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_broken_dot_env_file_names_the_line() {
        let dir = std::env::temp_dir().join(format!("aegis-config-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join(".env");
        write(&path, "AEGIS_OK=1\nnot a pair\n");
        let error = parse_env_file(&path).expect_err("refused");
        assert!(error.to_string().contains(":2:"), "{error}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_default_path_follows_xdg() {
        // Cannot mutate the environment safely in a parallel test, so only the
        // shape of the answer is checked.
        if let Some(path) = default_path() {
            assert!(path.ends_with("aegis/config.toml"));
        }
    }
}
