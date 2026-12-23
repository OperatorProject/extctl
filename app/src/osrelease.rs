// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::HashMap;
use std::fs;

/// Minimal parser for an os-release file (KEY="value" lines, supporting
/// both quoted and unquoted values, plus comments).
#[derive(Debug, Default, Clone)]
pub struct OsRelease {
    pub id: Option<String>,
    pub id_like: Option<String>,
    pub version_id: Option<String>,
    pub sysext_level: Option<String>,
}

impl OsRelease {
    /// Host os-release path. Tests may prefix it with `$EXTCTL_SYSROOT`
    /// (see `read_host`); production runs unset it.
    pub const HOST_PATH: &str = "/usr/lib/os-release";

    pub fn read(path: &str) -> Result<Self, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("reading {path}: {e}"))?;
        Ok(Self::parse(&text))
    }

    /// Read the host os-release, honouring `EXTCTL_SYSROOT` when set.
    /// The sysroot prefix exists so tests can point the binary at a
    /// fixture root instead of the real `/usr/lib/os-release`.
    pub fn read_host() -> Result<Self, String> {
        let path = match std::env::var_os("EXTCTL_SYSROOT") {
            Some(root) if !root.is_empty() => {
                std::path::PathBuf::from(root).join(Self::HOST_PATH.trim_start_matches('/'))
            }
            _ => std::path::PathBuf::from(Self::HOST_PATH),
        };
        Self::read(&path.to_string_lossy())
    }

    pub fn parse(text: &str) -> Self {
        let mut fields: HashMap<String, String> = HashMap::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let v = v.trim().trim_matches('"').trim_matches('\'');
            fields.insert(k.trim().to_string(), v.to_string());
        }
        Self {
            id: fields.get("ID").cloned(),
            id_like: fields.get("ID_LIKE").cloned(),
            version_id: fields.get("VERSION_ID").cloned(),
            sysext_level: fields.get("SYSEXT_LEVEL").cloned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic_fields() {
        let r = OsRelease::parse("ID=fedora\nVERSION_ID=\"44\"\n# comment\nSYSEXT_LEVEL=1\n");
        assert_eq!(r.id.as_deref(), Some("fedora"));
        assert_eq!(r.version_id.as_deref(), Some("44"));
        assert_eq!(r.sysext_level.as_deref(), Some("1"));
    }

    #[test]
    fn tolerates_missing_fields() {
        let r = OsRelease::parse("NAME=foo\n");
        assert_eq!(r.id, None);
        assert_eq!(r.version_id, None);
    }

    #[test]
    fn strips_single_quotes_and_surrounding_whitespace() {
        let r = OsRelease::parse("  ID='operator'  \nVERSION_ID= 45 \n");
        assert_eq!(r.id.as_deref(), Some("operator"));
        assert_eq!(r.version_id.as_deref(), Some("45"));
    }

    #[test]
    fn skips_comments_blanks_and_lines_without_equals() {
        let r = OsRelease::parse("# ID=wrong\n\nnot-a-key-value\nID=right\n");
        assert_eq!(r.id.as_deref(), Some("right"));
    }

    #[test]
    fn later_duplicate_key_wins_and_empty_value_is_some() {
        let r = OsRelease::parse("ID=first\nID=second\nVERSION_ID=\n");
        assert_eq!(r.id.as_deref(), Some("second"));
        assert_eq!(r.version_id.as_deref(), Some(""));
    }

    #[test]
    fn parses_id_like() {
        let r = OsRelease::parse("ID=fedora\nID_LIKE=\"rhel centos\"\n");
        assert_eq!(r.id_like.as_deref(), Some("rhel centos"));
    }
}
