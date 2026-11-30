//! The allowlist: the programs that are allowed to use the network.
//!
//! Stored as a plain text file, one full program path per line. An entry
//! that is switched off is kept as `#off <path>`, so it can be switched back
//! on without being added again. Other lines that are empty or start with
//! `#` are ignored. (Older versions of appwall read `#off` lines as comments,
//! so a switched-off program stays blocked by them too.) Windows paths are
//! compared without regard to case, like Windows itself does.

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
# Lines starting with \"#off \" are programs that are switched off: they
# stay on the list but are blocked.
# Change it with `appwall allow`, `appwall pause`, `appwall resume` and
# `appwall remove`, or in the appwall window, which also apply the change.
# Editing this file by hand does nothing until you run `appwall enable`.
";

/// Marks an entry that is switched off.
const OFF_PREFIX: &str = "#off ";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    /// False when the program is switched off: kept on the list, but blocked.
    pub enabled: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AllowList {
    entries: Vec<Entry>,
}

impl AllowList {
    /// Parses the file contents. Duplicate entries are dropped (the first
    /// one wins).
    pub fn parse(text: &str) -> Self {
        let mut list = AllowList::default();
        for line in text.lines() {
            let line = line.trim();
            if let Some(path) = line.strip_prefix(OFF_PREFIX) {
                let path = path.trim();
                if !path.is_empty() && list.add(path) {
                    list.set_enabled(path, false);
                }
                continue;
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            list.add(line);
        }
        list
    }

    /// Every entry, switched on or off, in file order.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The paths that are switched on: the programs that may use the network.
    pub fn active(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|e| e.enabled)
            .map(|e| e.path.clone())
            .collect()
    }

    pub fn contains(&self, path: &str) -> bool {
        self.position(path).is_some()
    }

    /// The path as written on the list, for a path given in any case.
    pub fn stored_path(&self, path: &str) -> Option<&str> {
        self.position(path).map(|i| self.entries[i].path.as_str())
    }

    /// Whether the entry is switched on, or None if it is not on the list.
    pub fn is_enabled(&self, path: &str) -> Option<bool> {
        self.position(path).map(|i| self.entries[i].enabled)
    }

    /// Adds a path, switched on. Returns false if it was already present
    /// (switched on or off); the existing entry is left unchanged.
    pub fn add(&mut self, path: &str) -> bool {
        if self.contains(path) {
            return false;
        }
        self.entries.push(Entry {
            path: path.to_string(),
            enabled: true,
        });
        true
    }

    /// Switches an entry on or off. Returns false if it is not on the list.
    pub fn set_enabled(&mut self, path: &str, enabled: bool) -> bool {
        match self.position(path) {
            Some(i) => {
                self.entries[i].enabled = enabled;
                true
            }
            None => false,
        }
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
            if !entry.enabled {
                text.push_str(OFF_PREFIX);
            }
            text.push_str(&entry.path);
            text.push('\n');
        }
        text
    }

    fn position(&self, path: &str) -> Option<usize> {
        let wanted = fold(path);
        self.entries.iter().position(|e| fold(&e.path) == wanted)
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
            list.active(),
            vec![
                "C:\\Windows\\System32\\svchost.exe".to_string(),
                "C:\\a.exe".to_string()
            ]
        );
        assert_eq!(list.entries().len(), 2);
    }

    #[test]
    fn switched_off_entries() {
        let text = "# comment\nC:\\a.exe\n#off C:\\b.exe\n#off   \n#offC:\\c.exe\n#off c:\\A.EXE\n";
        let mut list = AllowList::parse(text);
        // "#off" with nothing after it, "#offC:..." (no space) and a
        // duplicate of an existing entry are not entries.
        assert_eq!(list.entries().len(), 2);
        assert_eq!(list.active(), vec!["C:\\a.exe".to_string()]);
        assert_eq!(list.is_enabled("c:\\B.exe"), Some(false));
        assert_eq!(list.is_enabled("C:\\a.exe"), Some(true));
        assert_eq!(list.is_enabled("C:\\x.exe"), None);
        assert_eq!(list.stored_path("c:\\b.EXE"), Some("C:\\b.exe"));
        assert_eq!(list.stored_path("C:\\x.exe"), None);
        // Adding an entry that is switched off leaves it off.
        assert!(!list.add("C:\\b.exe"));
        assert_eq!(list.is_enabled("C:\\b.exe"), Some(false));

        assert!(list.set_enabled("C:\\B.EXE", true));
        assert!(list.set_enabled("C:\\a.exe", false));
        assert!(!list.set_enabled("C:\\x.exe", true));
        assert_eq!(list.active(), vec!["C:\\b.exe".to_string()]);

        let text = list.to_text();
        assert!(text.contains("\n#off C:\\a.exe\n"));
        assert!(text.contains("\nC:\\b.exe\n"));
        assert_eq!(AllowList::parse(&text), list);
        // Removing works for switched-off entries too.
        assert!(list.remove("c:\\a.exe"));
        assert_eq!(list.entries().len(), 1);
    }

    #[test]
    fn header_lines_are_not_entries() {
        let list = AllowList::parse(&AllowList::default().to_text());
        assert!(list.entries().is_empty());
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
            list.active(),
            vec!["C:\\Windows\\System32\\svchost.exe".to_string()]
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
