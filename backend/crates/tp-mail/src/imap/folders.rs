//! Finding the Sent, Spam, Trash and Archive folders.
//!
//! # Why this is not a constant
//!
//! There is no fixed name. Gmail localises them (`[Gmail]/Papelera`), Outlook
//! uses `Junk Email`, Dovecot uses `Junk`, Zoho uses `Spam`, and a user can
//! rename any of them. Hard-coding `"Spam"` means the warmup rescue — the
//! feature that finds our own warmup mail in the spam folder and moves it to
//! the inbox, which is most of what makes warmup work — silently does nothing
//! for most providers.
//!
//! # The order of evidence
//!
//! 1. **RFC 6154 `SPECIAL-USE` attributes.** `\Sent`, `\Junk`, `\Trash`,
//!    `\Archive`, `\Drafts`, `\All`. Authoritative when present, and both Gmail
//!    and Microsoft 365 do present them.
//! 2. **Known provider paths.** `[Gmail]/Sent Mail` and friends, for servers
//!    that advertise `XLIST` but not `SPECIAL-USE`.
//! 3. **Name heuristics**, matched case-insensitively against the leaf name
//!    only, so `Archive/2019/Junk mail` does not become the spam folder.

use futures::TryStreamExt as _;
use std::fmt;

use async_imap::imap_proto::NameAttribute;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::error::{MailError, Result};
use crate::imap::session::ImapSession;

/// The roles we care about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// Where our own sends land — used by the Sent-folder probe.
    Sent,
    /// Where the receiving side files spam — used by the warmup rescue.
    Spam,
    /// Deleted mail.
    Trash,
    /// Drafts.
    Drafts,
    /// Archive.
    Archive,
    /// Gmail's "All Mail".
    All,
}

impl Role {
    /// The RFC 6154 attribute for this role.
    #[must_use]
    pub const fn special_use(self) -> &'static str {
        match self {
            Self::Sent => "\\Sent",
            Self::Spam => "\\Junk",
            Self::Trash => "\\Trash",
            Self::Drafts => "\\Drafts",
            Self::Archive => "\\Archive",
            Self::All => "\\All",
        }
    }

    /// Leaf names that conventionally mean this role, lowercased.
    #[must_use]
    pub const fn name_hints(self) -> &'static [&'static str] {
        match self {
            Self::Sent => &[
                "sent",
                "sent mail",
                "sent items",
                "sent messages",
                "gesendet",
            ],
            Self::Spam => &["spam", "junk", "junk email", "junk e-mail", "bulk mail"],
            Self::Trash => &[
                "trash",
                "deleted",
                "deleted items",
                "deleted messages",
                "bin",
            ],
            Self::Drafts => &["drafts", "draft"],
            Self::Archive => &["archive", "archives", "all mail"],
            Self::All => &["all mail", "archive"],
        }
    }

    /// A stable label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Spam => "spam",
            Self::Trash => "trash",
            Self::Drafts => "drafts",
            Self::Archive => "archive",
            Self::All => "all",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One mailbox as the server described it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderInfo {
    /// The full name, as it must be passed to `SELECT`.
    pub name: String,
    /// The hierarchy delimiter, when the server gave one.
    pub delimiter: Option<String>,
    /// The `LIST` attributes, verbatim.
    pub attributes: Vec<String>,
}

impl FolderInfo {
    /// Can this mailbox be selected at all?
    ///
    /// `[Gmail]` is a real `LIST` entry and a `SELECT` on it fails; treating it
    /// as a candidate produces a confusing error much later.
    #[must_use]
    pub fn is_selectable(&self) -> bool {
        !self
            .attributes
            .iter()
            .any(|attribute| attribute.eq_ignore_ascii_case("\\Noselect"))
    }

    /// The last path component.
    #[must_use]
    pub fn leaf(&self) -> &str {
        let delimiter = self.delimiter.as_deref().unwrap_or("/");
        self.name.rsplit(delimiter).next().unwrap_or(&self.name)
    }

    /// Does this mailbox carry `role`'s RFC 6154 attribute?
    #[must_use]
    pub fn has_special_use(&self, role: Role) -> bool {
        self.attributes
            .iter()
            .any(|attribute| attribute.eq_ignore_ascii_case(role.special_use()))
    }
}

/// The discovered folder names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpecialFolders {
    /// Every selectable mailbox, for the folder picker.
    pub all: Vec<FolderInfo>,
    /// `\Sent`.
    pub sent: Option<String>,
    /// `\Junk`.
    pub spam: Option<String>,
    /// `\Trash`.
    pub trash: Option<String>,
    /// `\Drafts`.
    pub drafts: Option<String>,
    /// `\Archive`.
    pub archive: Option<String>,
    /// Whether the server advertised any RFC 6154 attribute at all.
    ///
    /// When false, the names above came from heuristics and a UI should let the
    /// operator correct them.
    pub special_use_supported: bool,
}

impl SpecialFolders {
    /// The name for a role.
    #[must_use]
    pub fn role(&self, role: Role) -> Option<&str> {
        match role {
            Role::Sent => self.sent.as_deref(),
            Role::Spam => self.spam.as_deref(),
            Role::Trash => self.trash.as_deref(),
            Role::Drafts => self.drafts.as_deref(),
            Role::Archive | Role::All => self.archive.as_deref(),
        }
    }

    /// Resolve every role from a `LIST` result.
    #[must_use]
    pub fn from_listing(folders: Vec<FolderInfo>) -> Self {
        let special_use_supported = folders.iter().any(|folder| {
            [
                Role::Sent,
                Role::Spam,
                Role::Trash,
                Role::Drafts,
                Role::Archive,
                Role::All,
            ]
            .iter()
            .any(|role| folder.has_special_use(*role))
        });

        let resolve = |role: Role| -> Option<String> {
            // 1. RFC 6154.
            if let Some(found) = folders
                .iter()
                .find(|folder| folder.is_selectable() && folder.has_special_use(role))
            {
                return Some(found.name.clone());
            }
            // 2. Known provider paths, before the generic hints so
            //    `[Gmail]/Spam` beats a user folder literally named "Spam".
            if let Some(found) = folders.iter().find(|folder| {
                folder.is_selectable()
                    && PROVIDER_PATHS.iter().any(|(candidate, candidate_role)| {
                        *candidate_role == role && folder.name.eq_ignore_ascii_case(candidate)
                    })
            }) {
                return Some(found.name.clone());
            }
            // 3. Leaf-name heuristics.
            folders
                .iter()
                .find(|folder| {
                    folder.is_selectable() && {
                        let leaf = folder.leaf().to_ascii_lowercase();
                        role.name_hints().contains(&leaf.as_str())
                    }
                })
                .map(|folder| folder.name.clone())
        };

        Self {
            sent: resolve(Role::Sent),
            spam: resolve(Role::Spam),
            trash: resolve(Role::Trash),
            drafts: resolve(Role::Drafts),
            archive: resolve(Role::Archive),
            special_use_supported,
            all: folders,
        }
    }
}

/// Provider-specific full paths, checked before the generic name hints.
const PROVIDER_PATHS: &[(&str, Role)] = &[
    ("[Gmail]/Sent Mail", Role::Sent),
    ("[Gmail]/Spam", Role::Spam),
    ("[Gmail]/Trash", Role::Trash),
    ("[Gmail]/Drafts", Role::Drafts),
    ("[Gmail]/All Mail", Role::Archive),
    ("[Google Mail]/Sent Mail", Role::Sent),
    ("[Google Mail]/Spam", Role::Spam),
    ("[Google Mail]/Trash", Role::Trash),
    ("Junk Email", Role::Spam),
    ("Deleted Items", Role::Trash),
    ("Sent Items", Role::Sent),
];

/// Run `LIST "" "*"` and resolve the roles.
pub async fn discover<S>(session: &mut ImapSession<S>) -> Result<SpecialFolders>
where
    S: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    let stream = session
        .inner()
        .list(Some(""), Some("*"))
        .await
        .map_err(|err| MailError::Imap(format!("LIST: {err}")))?;
    let names: Vec<async_imap::types::Name> = stream
        .try_collect()
        .await
        .map_err(|err| MailError::Imap(format!("LIST: {err}")))?;

    let folders = names
        .iter()
        .map(|name| FolderInfo {
            name: name.name().to_owned(),
            delimiter: name.delimiter().map(str::to_owned),
            attributes: name.attributes().iter().map(render_attribute).collect(),
        })
        .collect();
    Ok(SpecialFolders::from_listing(folders))
}

/// Render a `LIST` attribute as the backslash-prefixed name RFC 6154 uses.
fn render_attribute(attribute: &NameAttribute<'_>) -> String {
    match attribute {
        NameAttribute::NoInferiors => "\\Noinferiors".to_owned(),
        NameAttribute::NoSelect => "\\Noselect".to_owned(),
        NameAttribute::Marked => "\\Marked".to_owned(),
        NameAttribute::Unmarked => "\\Unmarked".to_owned(),
        NameAttribute::All => "\\All".to_owned(),
        NameAttribute::Archive => "\\Archive".to_owned(),
        NameAttribute::Drafts => "\\Drafts".to_owned(),
        NameAttribute::Flagged => "\\Flagged".to_owned(),
        NameAttribute::Junk => "\\Junk".to_owned(),
        NameAttribute::Sent => "\\Sent".to_owned(),
        NameAttribute::Trash => "\\Trash".to_owned(),
        NameAttribute::Extension(name) => format!("\\{name}"),
        // `NameAttribute` is `#[non_exhaustive]`-shaped in practice: new
        // RFC 6154-adjacent attributes appear. An unknown one is recorded as
        // its debug form rather than dropped, so a folder-picker still shows it.
        other => format!("{other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str, attributes: &[&str]) -> FolderInfo {
        FolderInfo {
            name: name.to_owned(),
            delimiter: Some("/".to_owned()),
            attributes: attributes.iter().map(|a| (*a).to_owned()).collect(),
        }
    }

    #[test]
    fn special_use_attributes_win() {
        let folders = vec![
            folder("INBOX", &[]),
            folder("Papelera", &["\\Trash"]),
            folder("Enviados", &["\\Sent"]),
            folder("Correo no deseado", &["\\Junk"]),
            // A user folder literally named "Trash" must not beat the attribute.
            folder("Old/Trash", &[]),
        ];
        let special = SpecialFolders::from_listing(folders);
        assert!(special.special_use_supported);
        assert_eq!(special.trash.as_deref(), Some("Papelera"));
        assert_eq!(special.sent.as_deref(), Some("Enviados"));
        assert_eq!(special.spam.as_deref(), Some("Correo no deseado"));
    }

    #[test]
    fn gmail_paths_are_found_without_special_use() {
        let folders = vec![
            folder("INBOX", &[]),
            folder("[Gmail]", &["\\Noselect"]),
            folder("[Gmail]/Sent Mail", &[]),
            folder("[Gmail]/Spam", &[]),
            folder("[Gmail]/Trash", &[]),
            folder("[Gmail]/All Mail", &[]),
        ];
        let special = SpecialFolders::from_listing(folders);
        assert!(
            !special.special_use_supported,
            "no attributes were advertised"
        );
        assert_eq!(special.sent.as_deref(), Some("[Gmail]/Sent Mail"));
        assert_eq!(special.spam.as_deref(), Some("[Gmail]/Spam"));
        assert_eq!(special.archive.as_deref(), Some("[Gmail]/All Mail"));
    }

    #[test]
    fn a_noselect_container_is_never_chosen() {
        let folders = vec![folder("[Gmail]", &["\\Noselect", "\\All"])];
        let special = SpecialFolders::from_listing(folders);
        assert_eq!(
            special.archive, None,
            "SELECT on a \\Noselect mailbox fails much later and confusingly"
        );
    }

    #[test]
    fn outlook_names_are_recognised() {
        let folders = vec![
            folder("Inbox", &[]),
            folder("Sent Items", &[]),
            folder("Junk Email", &[]),
            folder("Deleted Items", &[]),
        ];
        let special = SpecialFolders::from_listing(folders);
        assert_eq!(special.sent.as_deref(), Some("Sent Items"));
        assert_eq!(special.spam.as_deref(), Some("Junk Email"));
        assert_eq!(special.trash.as_deref(), Some("Deleted Items"));
    }

    #[test]
    fn a_nested_folder_is_matched_on_its_leaf_not_its_path() {
        let folders = vec![
            folder("INBOX", &[]),
            // Must NOT become the spam folder.
            folder("Archive/2019/Junk mail from Bob", &[]),
            folder("Junk", &[]),
        ];
        let special = SpecialFolders::from_listing(folders);
        assert_eq!(special.spam.as_deref(), Some("Junk"));
    }

    #[test]
    fn nothing_matching_yields_nothing_rather_than_a_guess() {
        let folders = vec![folder("INBOX", &[]), folder("Work", &[])];
        let special = SpecialFolders::from_listing(folders);
        assert_eq!(special.spam, None);
        assert_eq!(special.sent, None);
        assert!(
            !special.all.is_empty(),
            "the raw listing is still available"
        );
    }

    #[test]
    fn leaf_uses_the_servers_delimiter() {
        let dotted = FolderInfo {
            name: "INBOX.Junk".to_owned(),
            delimiter: Some(".".to_owned()),
            attributes: Vec::new(),
        };
        assert_eq!(dotted.leaf(), "Junk");
    }
}
