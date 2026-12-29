//! Saved commands with `{{variable}}` placeholders.
//!
//! The [`Snippet`] type itself lives in `veyhost-core` (beside hosts
//! and identities, so the encrypted store and the sync layer share one
//! definition) and is re-exported here with the placeholder grammar:
//! `{{name}}` must be supplied, `{{name=default}}` falls back to the
//! default. Names are `[A-Za-z_][A-Za-z0-9_-]*`; there is no brace
//! escaping — every `{{` starts a placeholder and a malformed one is a
//! validation error, never text silently sent to the shell.
//!
//! Expansion is plain substitution: values are inserted verbatim, not
//! shell-escaped, because a snippet is the user's own command and a
//! value like `nginx php-fpm` or `--since today` is meant to become
//! shell words. The UI must therefore treat the expanded string as a
//! command the user is about to run (show it, let them edit it), which
//! is the same trust level as typing it in the terminal.

use std::collections::HashMap;

pub use veyhost_core::{
    Snippet, SnippetVariable, ValidationError, extract_snippet_variables, normalize_snippet_tags,
};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SnippetError {
    #[error(transparent)]
    Invalid(#[from] ValidationError),
    /// Variables with no supplied value and no default, in order of
    /// first appearance. All of them are listed so the UI can prompt
    /// for every missing value in one round.
    #[error("missing values for snippet variables: {}", .0.join(", "))]
    MissingVariables(Vec<String>),
}

pub type Result<T> = std::result::Result<T, SnippetError>;

/// Placeholders in `command`, de-duplicated, in order of first
/// appearance. Errors on a malformed placeholder or conflicting
/// defaults for one variable.
pub fn extract_variables(command: &str) -> Result<Vec<SnippetVariable>> {
    Ok(extract_snippet_variables(command)?)
}

/// Validate a snippet about to be saved: name and command non-empty,
/// placeholders well-formed. (Tag cleanup is
/// [`normalize_snippet_tags`], applied by `Snippet::with_tags` and by
/// the store's snippet CRUD.)
pub fn validate_snippet(snippet: &Snippet) -> Result<()> {
    Ok(snippet.validate()?)
}

/// Substitute `{{name}}` / `{{name=default}}` placeholders in
/// `command` from `values`, falling back to each placeholder's
/// default. Extra values are ignored. Returns
/// [`SnippetError::MissingVariables`] listing *every* variable that
/// has neither a value nor a default, and
/// [`SnippetError::Invalid`] for a malformed placeholder.
pub fn expand(command: &str, values: &HashMap<String, String>) -> Result<String> {
    expand_with(command, |name| values.get(name).map(String::as_str))
}

/// [`expand`] with a lookup closure instead of a map — for built-ins
/// (`host`, `user`, …) the caller resolves on demand.
pub fn expand_with<'a>(command: &str, lookup: impl Fn(&str) -> Option<&'a str>) -> Result<String> {
    // Validate the whole command first so a malformed placeholder
    // late in the string cannot produce a half-expanded command.
    let variables = extract_variables(command)?;
    let mut missing: Vec<String> = Vec::new();
    for variable in &variables {
        if lookup(&variable.name).is_none() && variable.default.is_none() {
            missing.push(variable.name.clone());
        }
    }
    if !missing.is_empty() {
        return Err(SnippetError::MissingVariables(missing));
    }

    let mut out = String::with_capacity(command.len());
    let mut rest = command;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        // extract_variables already proved every placeholder closes.
        let end = after.find("}}").expect("validated placeholder");
        let inner = after[..end].trim();
        let (name, default) = match inner.split_once('=') {
            Some((name, default)) => (name.trim(), Some(default.trim())),
            None => (inner, None),
        };
        // A later bare repeat uses the default declared elsewhere, so
        // resolve through the extracted variable, not just this site.
        let declared_default = variables
            .iter()
            .find(|v| v.name == name)
            .and_then(|v| v.default.as_deref());
        let value = lookup(name)
            .or(default)
            .or(declared_default)
            .expect("missing variables returned above");
        out.push_str(value);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// [`expand`] for a saved snippet.
pub fn expand_snippet(snippet: &Snippet, values: &HashMap<String, String>) -> Result<String> {
    expand(&snippet.command, values)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn values(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn expand_substitutes_values_and_defaults() {
        let command = "journalctl -u {{service}} -n {{lines=100}} --since {{since=today}}";
        assert_eq!(
            expand(command, &values(&[("service", "nginx")])).unwrap(),
            "journalctl -u nginx -n 100 --since today"
        );
        // Supplied values beat defaults; whitespace is tolerated.
        assert_eq!(
            expand(
                "echo {{ msg = hi }} {{msg}}",
                &values(&[("msg", "hello world")])
            )
            .unwrap(),
            "echo hello world hello world"
        );
        // A bare repeat picks up the default declared at another site.
        assert_eq!(
            expand("echo {{port}} {{port=22}}", &values(&[])).unwrap(),
            "echo 22 22"
        );
        // No placeholders: verbatim, braces in shell syntax untouched.
        assert_eq!(
            expand("echo {a,b} $HOME", &values(&[])).unwrap(),
            "echo {a,b} $HOME"
        );
        // Values are inserted verbatim (documented: not shell-escaped).
        assert_eq!(
            expand("systemctl restart {{units}}", &values(&[("units", "a b")])).unwrap(),
            "systemctl restart a b"
        );
    }

    #[test]
    fn expand_reports_every_missing_variable() {
        let err = expand(
            "ssh {{user}}@{{host}} -p {{port=22}} {{extra}}",
            &values(&[("user", "deploy")]),
        )
        .unwrap_err();
        assert_eq!(
            err,
            SnippetError::MissingVariables(vec!["host".into(), "extra".into()])
        );
    }

    #[test]
    fn expand_rejects_malformed_placeholders() {
        for bad in [
            "echo {{}}",
            "echo {{1x}}",
            "echo {{x}",
            "echo {{x=1}} {{x=2}}",
        ] {
            assert!(
                matches!(expand(bad, &values(&[])), Err(SnippetError::Invalid(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn snippet_round_trip_and_validation() {
        let snippet = Snippet::new(Uuid::new_v4(), "restart", "systemctl restart {{service}}")
            .unwrap()
            .with_description("restart one unit")
            .with_tags(["systemd", " ops "]);
        validate_snippet(&snippet).unwrap();
        assert_eq!(snippet.description, "restart one unit");
        assert_eq!(snippet.tags, vec!["systemd", "ops"]);
        assert_eq!(
            expand_snippet(&snippet, &values(&[("service", "nginx")])).unwrap(),
            "systemctl restart nginx"
        );
        let json = serde_json::to_string(&snippet).unwrap();
        let back: Snippet = serde_json::from_str(&json).unwrap();
        assert_eq!(snippet, back);
    }
}
