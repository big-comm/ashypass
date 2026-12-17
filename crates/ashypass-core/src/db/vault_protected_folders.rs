//! The vault's record of protected folders (`crate::protected_folder`):
//! where each one is and the secrets that open it, sealed with the vault
//! key like every other secret.

use super::Vault;
use crate::protected_folder::FolderSecrets;
use crate::{Error, Result};
use rusqlite::params;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// A protected folder as the vault lists it, without its secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedFolderRecord {
    pub id: i64,
    pub mount: PathBuf,
    pub cipher: PathBuf,
    pub open_with_vault: bool,
    /// The file left in the folder while it is locked; `None` for a folder
    /// recorded before the name was kept.
    pub placeholder_name: Option<String>,
}

impl Vault {
    /// Remember a folder whose files `secrets` encrypt and which holds
    /// `placeholder_name` while it is locked.
    ///
    /// # Errors
    /// `Locked`; `Sqlite` when `mount` is recorded already.
    pub fn add_protected_folder(
        &self,
        mount: &Path,
        cipher: &Path,
        secrets: &FolderSecrets,
        placeholder_name: &str,
        open_with_vault: bool,
    ) -> Result<i64> {
        let json = Zeroizing::new(serde_json::to_string(secrets)?);
        let sealed = self.encrypt(&json)?;
        self.conn.execute(
            "INSERT INTO protected_folders
                 (mount, cipher, secrets_encrypted, open_with_vault, created_at, placeholder_name)
             VALUES (?, ?, ?, ?, ?, ?)",
            params![
                mount.as_os_str().as_bytes(),
                cipher.as_os_str().as_bytes(),
                sealed,
                open_with_vault,
                chrono::Utc::now().timestamp(),
                placeholder_name
            ],
        )?;
        let id = self.conn.last_insert_rowid();
        self.notify_change();
        Ok(id)
    }

    /// Every protected folder, by path.
    ///
    /// # Errors
    /// `Sqlite`.
    pub fn protected_folders(&self) -> Result<Vec<ProtectedFolderRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, mount, cipher, open_with_vault, placeholder_name
             FROM protected_folders ORDER BY mount",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ProtectedFolderRecord {
                    id: r.get(0)?,
                    mount: PathBuf::from(std::ffi::OsString::from_vec(r.get(1)?)),
                    cipher: PathBuf::from(std::ffi::OsString::from_vec(r.get(2)?)),
                    open_with_vault: r.get(3)?,
                    placeholder_name: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// The secrets that open the folder `id`.
    ///
    /// # Errors
    /// `Locked`; `InvalidInput` when no folder has `id`; `Crypto`.
    pub fn protected_folder_secrets(&self, id: i64) -> Result<FolderSecrets> {
        let sealed: Vec<u8> = self
            .conn
            .query_row(
                "SELECT secrets_encrypted FROM protected_folders WHERE id = ?",
                params![id],
                |r| r.get(0),
            )
            .map_err(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => {
                    Error::InvalidInput(format!("no protected folder {id}"))
                }
                other => other.into(),
            })?;
        let json = Zeroizing::new(self.decrypt(&sealed)?);
        Ok(serde_json::from_str(&json)?)
    }

    /// Whether the folder `id` opens when the vault is unlocked.
    ///
    /// # Errors
    /// `Sqlite`.
    pub fn set_protected_folder_opens_with_vault(&self, id: i64, open: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE protected_folders SET open_with_vault = ? WHERE id = ?",
            params![open, id],
        )?;
        self.notify_change();
        Ok(())
    }

    /// Forget the folder `id`, once its protection was removed.
    ///
    /// # Errors
    /// `Sqlite`.
    pub fn remove_protected_folder(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM protected_folders WHERE id = ?", params![id])?;
        self.notify_change();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secrets() -> FolderSecrets {
        FolderSecrets {
            password: "p".repeat(64),
            master_key: "a".repeat(64),
            conf: "{\"Version\":2}".into(),
        }
    }

    #[test]
    fn folders_survive_a_rekey() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let mut vault = Vault::open(tmp.path()).unwrap();
        vault.set_master_password("master password here").unwrap();
        let mount = Path::new("/home/a/My Docs");
        let cipher = Path::new("/home/a/.My Docs.ashypass");
        let id = vault
            .add_protected_folder(mount, cipher, &secrets(), "Locked.txt", true)
            .unwrap();
        assert!(vault
            .add_protected_folder(mount, cipher, &secrets(), "Locked.txt", true)
            .is_err());

        vault
            .change_master_password("master password here", "another master password")
            .unwrap();
        let opened = vault.protected_folder_secrets(id).unwrap();
        assert_eq!(opened.password, secrets().password);
        assert_eq!(opened.conf, secrets().conf);

        vault
            .set_protected_folder_opens_with_vault(id, false)
            .unwrap();
        assert_eq!(
            vault.protected_folders().unwrap(),
            vec![ProtectedFolderRecord {
                id,
                mount: mount.into(),
                cipher: cipher.into(),
                open_with_vault: false,
                placeholder_name: Some("Locked.txt".into()),
            }]
        );

        vault.lock();
        assert!(matches!(
            vault.protected_folder_secrets(id),
            Err(Error::Locked)
        ));
        vault.unlock("another master password").unwrap();
        vault.remove_protected_folder(id).unwrap();
        assert!(vault.protected_folders().unwrap().is_empty());
    }

    /// A vault from before the placeholder name was kept gains the column,
    /// and its folders read back without a name.
    #[test]
    fn folders_recorded_before_the_name_was_kept() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        {
            let vault = Vault::open(tmp.path()).unwrap();
            vault
                .conn
                .execute_batch(
                    "ALTER TABLE protected_folders DROP COLUMN placeholder_name;
                     INSERT INTO protected_folders
                         (mount, cipher, secrets_encrypted, open_with_vault, created_at)
                     VALUES (x'2f61', x'2f2e61', x'00', 1, 0);
                     PRAGMA user_version = 0;",
                )
                .unwrap();
        }
        let vault = Vault::open(tmp.path()).unwrap();
        let folders = vault.protected_folders().unwrap();
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0].mount, Path::new("/a"));
        assert_eq!(folders[0].placeholder_name, None);
    }
}
