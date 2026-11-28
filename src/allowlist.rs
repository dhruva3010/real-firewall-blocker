//! The allowlist: the programs that are allowed to use the network.
//!
//! Stored as a plain text file, one full program path per line. Lines that
//! are empty or start with `#` are ignored. Windows paths are compared
//! without regard to case, like Windows itself does.

/// Text written to a fresh allowlist on first install.
///
/// `svchost.exe` hosts the core Windows network services (DHCP, which gives
/// the PC its IP address; DNS, which turns names into addresses; Windows
/// Update; time sync). Without it nothing on the PC can reach the network,
/// including the apps you allow later.
pub fn starter_text(system32: &str) -> String {
    let mut text = String::from(HEADER);
    text.push_str(system32.trim_end_matches('\\'));
    text.push_str("\\svchost.exe\n");
    text
}

const HEADER: &str = "\
# appwall allowlist: one full program path per line.
# Only programs listed here may send or receive network traffic.
# Change it with `appwall allow <path>` and `appwall remove <path>`,
# which also apply the change. Editing this file by hand does nothing
# until you run `appwall enable`.
";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AllowList {
    entries: Vec<String>,
}

impl AllowList {
    /// Parses the file contents. Duplicate entries are dropped.
    pub fn parse(text: &str) -> Self {
        let mut list = AllowList::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            list.add(line);
        }
        list
    }

    pub fn entries(&self) -> &[String] {
        &self.entries
    }

    pub fn contains(&self, path: &str) -> bool {
        self.position(path).is_some()
    }

    /// Adds a path. Returns false if it was already present.
    pub fn add(&mut self, path: &str) -> bool {
        if self.contains(path) {
            return false;
        }
        self.entries.push(path.to_string());
        true
    }

    /// Removes a path. Returns false if it was not present.
    pub fn remove(&mut self, path: &str) -> bool {
        match self.position(path) {
            Some(i) => {
                self.entries.remove(i);
                true
            }
            None => false,
        }
    }

    pub fn to_text(&self) -> String {
        let mut text = String::from(HEADER);
        for entry in &self.entries {
            text.push_str(entry);
            text.push('\n');
        }
        text
    }

    fn position(&self, path: &str) -> Option<usize> {
        let wanted = fold(path);
        self.entries.iter().position(|e| fold(e) == wanted)
    }
}

/// Case folding used for comparing Windows paths.
pub fn fold(path: &str) -> String {
    path.to_lowercase()
}

/// Turns the `\\?\` form returned by `std::fs::canonicalize` on Windows back
/// into an ordinary path: `\\?\C:\x` becomes `C:\x` and
/// `\\?\UNC\server\share` becomes `\\server\share`.
pub fn normalize(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    if let Some(rest) = path.strip_prefix(r"\\?\") {
        let b = rest.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return rest.to_string();
        }
    }
    path.to_string()
}

/// True if `path` is inside one of `protected_roots` (folders that only
/// administrators can change, such as `C:\Windows` and `C:\Program Files`).
///
/// A program outside those folders could be replaced by malware running as
/// a normal user, and the replacement would inherit its network access, so
/// the CLI warns about it.
pub fn is_in_protected_folder(path: &str, protected_roots: &[String]) -> bool {
    let p = fold(path);
    protected_roots.iter().any(|root| {
        let mut r = fold(root.trim_end_matches('\\'));
        if r.is_empty() {
            return false;
        }
        r.push('\\');
        p.starts_with(&r)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_skips_comments_blanks_and_duplicates() {
        let list = AllowList::parse(
            "# comment\n\n  C:\\Windows\\System32\\svchost.exe  \r\nc:\\windows\\system32\\SVCHOST.EXE\nC:\\a.exe\n",
        );
        assert_eq!(
            list.entries(),
            &[
                "C:\\Windows\\System32\\svchost.exe".to_string(),
                "C:\\a.exe".to_string()
            ]
        );
    }

    #[test]
    fn add_and_remove_ignore_case() {
        let mut list = AllowList::default();
        assert!(list.add("C:\\Program Files\\App\\app.exe"));
        assert!(!list.add("c:\\program files\\app\\APP.exe"));
        assert!(list.contains("C:\\PROGRAM FILES\\APP\\APP.EXE"));
        assert!(list.remove("c:\\program files\\app\\app.exe"));
        assert!(!list.remove("c:\\program files\\app\\app.exe"));
        assert!(list.entries().is_empty());
    }

    #[test]
    fn text_round_trips() {
        let mut list = AllowList::default();
        list.add("C:\\x\\a.exe");
        list.add("D:\\b.exe");
        assert_eq!(AllowList::parse(&list.to_text()), list);
    }

    #[test]
    fn starter_list_contains_svchost() {
        let list = AllowList::parse(&starter_text("C:\\Windows\\System32\\"));
        assert_eq!(
            list.entries(),
            &["C:\\Windows\\System32\\svchost.exe".to_string()]
        );
    }

    #[test]
    fn normalize_strips_verbatim_prefix() {
        assert_eq!(
            normalize(r"\\?\C:\Program Files\a.exe"),
            r"C:\Program Files\a.exe"
        );
        assert_eq!(normalize(r"\\?\UNC\srv\share\a.exe"), r"\\srv\share\a.exe");
        assert_eq!(normalize(r"C:\a.exe"), r"C:\a.exe");
        // Not a drive path: left alone.
        assert_eq!(normalize(r"\\?\Volume{x}\a.exe"), r"\\?\Volume{x}\a.exe");
    }

    #[test]
    fn protected_folder_check() {
        let roots = vec![
            "C:\\Windows".to_string(),
            "C:\\Program Files\\".to_string(),
            String::new(),
        ];
        assert!(is_in_protected_folder(
            "C:\\Windows\\System32\\svchost.exe",
            &roots
        ));
        assert!(is_in_protected_folder(
            "c:\\program files\\Mozilla Firefox\\firefox.exe",
            &roots
        ));
        assert!(!is_in_protected_folder(
            "C:\\Users\\me\\AppData\\Local\\app.exe",
            &roots
        ));
        // A sibling folder that merely starts with the same letters is not inside.
        assert!(!is_in_protected_folder("C:\\WindowsApps2\\x.exe", &roots));
        assert!(!is_in_protected_folder(
            "C:\\Program Files Evil\\x.exe",
            &roots
        ));
    }
}
