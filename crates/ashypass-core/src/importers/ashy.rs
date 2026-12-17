//! Password-protected `.ashy` exports.
//!
//! Version 1 documents contain importable JSON entries. Version 2 keeps that
//! compatibility and embeds a consistent SQLite snapshot so folders, tags,
//! history, trash, attachments, and sync metadata can be restored losslessly.

use crate::backup::files::{
    publish_new, unique_temporary_path, write_private_new, write_private_replacing,
};
use crate::db::vault::{NewEntry, PasswordEntry, Vault};
use crate::importers::report::{self, ImportCandidate, ImportPreview, ImportReport, ParsedImport};
use crate::{Error, Result};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rand::RngCore;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

const MAGIC: &[u8; 7] = b"ASHYP\x00\x01";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const ARGON2_T: u32 = 3;
const ARGON2_M_KIB: u32 = 65_536;
const ARGON2_P: u32 = 4;
const MAX_ARGON2_T: u32 = 12;
const MAX_ARGON2_M_KIB: u32 = 1_048_576;
const MAX_ARGON2_P: u32 = 16;
/// Largest `.ashy` file accepted. The whole file is decrypted in memory
/// (plus a base64 snapshot), so this bounds peak memory use.
const MAX_EXPORT_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportEntry {
    /// Absent in files from before item types: a login.
    #[serde(default = "default_item_type", skip_serializing_if = "is_login")]
    pub item_type: String,
    /// Fields of cards and identities, extra websites (JSON).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra: Option<String>,
    pub title: String,
    pub username: Option<String>,
    pub url: Option<String>,
    pub password: String,
    pub notes: Option<String>,
    pub totp_secret: Option<String>,
    pub totp_algorithm: String,
    pub totp_digits: u8,
    pub totp_period: u32,
    pub category: Option<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub tags: Vec<String>,
}

fn default_item_type() -> String {
    crate::db::vault::ITEM_LOGIN.to_string()
}

fn is_login(item_type: &str) -> bool {
    item_type == crate::db::vault::ITEM_LOGIN
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportDocument {
    pub version: u32,
    pub created_at: i64,
    pub entries: Vec<ExportEntry>,
    #[serde(default)]
    pub folders: Vec<String>,
    /// Base64 SQLite snapshot. Added in document version 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_snapshot: Option<String>,
}

fn derive_key(
    password: &str,
    salt: &[u8],
    time_cost: u32,
    memory_kib: u32,
    parallelism: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    // Bound `parallelism` before using it in `8 * parallelism`, so a hostile
    // header cannot overflow the multiplication.
    if parallelism == 0
        || parallelism > MAX_ARGON2_P
        || time_cost == 0
        || time_cost > MAX_ARGON2_T
        || memory_kib < 8 * parallelism
        || memory_kib > MAX_ARGON2_M_KIB
    {
        return Err(Error::InvalidInput("unsafe .ashy Argon2 parameters".into()));
    }
    let params = Params::new(memory_kib, time_cost, parallelism, Some(32))
        .map_err(|error| Error::Argon2(error.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut output = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password.as_bytes(), salt, output.as_mut())
        .map_err(|error| Error::Argon2(error.to_string()))?;
    Ok(output)
}

fn entry_from(entry: PasswordEntry, tags: Vec<String>) -> ExportEntry {
    ExportEntry {
        item_type: entry.item_type,
        extra: entry.extra,
        title: entry.title,
        username: entry.username,
        url: entry.url,
        password: entry.password.unwrap_or_default(),
        notes: entry.notes,
        totp_secret: entry.totp_secret,
        totp_algorithm: entry.totp_algorithm,
        totp_digits: entry.totp_digits,
        totp_period: entry.totp_period,
        category: entry.category,
        favorite: entry.favorite,
        tags,
    }
}

/// Export only `ids` (to share them): the same encrypted format, without
/// the database snapshot, so the receiver imports exactly these entries.
/// Returns how many were written.
///
/// # Errors
/// `InvalidInput` when `export_password` is empty or none of `ids` exists;
/// `Locked`, `Crypto` or `Sqlite` when an entry cannot be read; `Argon2` or
/// `Crypto` when the encryption fails; `Json` when the document cannot be
/// serialized; `Io` when `path` cannot be written.
pub fn export_entries(
    vault: &Vault,
    ids: &[i64],
    path: impl AsRef<Path>,
    export_password: &str,
) -> Result<usize> {
    if export_password.is_empty() {
        return Err(Error::InvalidInput("export password is empty".into()));
    }
    let mut entries = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(full) = vault.get_without_touch(*id)? {
            entries.push(entry_from(full, vault.tags_of(*id)?));
        }
    }
    if entries.is_empty() {
        return Err(Error::InvalidInput("nothing to export".into()));
    }
    let doc = ExportDocument {
        version: 2,
        created_at: chrono::Utc::now().timestamp(),
        folders: Vec::new(),
        database_snapshot: None,
        entries,
    };
    let entry_count = doc.entries.len();
    let plaintext = Zeroizing::new(serde_json::to_vec(&doc)?);
    drop(doc);
    let output = encrypt_document(
        &plaintext,
        export_password,
        ARGON2_T,
        ARGON2_M_KIB,
        ARGON2_P,
    )?;
    write_private_replacing(path.as_ref(), &output)?;
    Ok(entry_count)
}

/// Write every entry, the folders and a snapshot of the database to `path`, encrypted with
/// `export_password`. Returns how many entries were written.
///
/// # Errors
/// `InvalidInput` when `export_password` is empty; `Locked`, `Crypto` or
/// `Sqlite` when the vault cannot be read or snapshotted; `Argon2` or `Crypto`
/// when the encryption fails; `Json` when the document cannot be serialized;
/// `Io` when the snapshot or `path` cannot be read or written.
pub fn export_vault(vault: &Vault, path: impl AsRef<Path>, export_password: &str) -> Result<usize> {
    if export_password.is_empty() {
        return Err(Error::InvalidInput("export password is empty".into()));
    }

    let summaries = vault.list(None)?;
    let mut entries = Vec::with_capacity(summaries.len());
    for summary in summaries {
        if let Some(full) = vault.get_without_touch(summary.id)? {
            entries.push(entry_from(full, vault.tags_of(summary.id)?));
        }
    }

    let snapshot_path = unique_temporary_path(vault.db_path(), "ashy-snapshot");
    vault.backup_to(&snapshot_path)?;
    let snapshot_result = fs::read(&snapshot_path);
    let _ = fs::remove_file(&snapshot_path);
    let snapshot = snapshot_result?;

    let doc = ExportDocument {
        version: 2,
        created_at: chrono::Utc::now().timestamp(),
        entries,
        folders: vault.categories()?,
        database_snapshot: Some(STANDARD.encode(snapshot)),
    };
    let entry_count = doc.entries.len();
    let plaintext = Zeroizing::new(serde_json::to_vec(&doc)?);
    drop(doc);
    let output = encrypt_document(
        &plaintext,
        export_password,
        ARGON2_T,
        ARGON2_M_KIB,
        ARGON2_P,
    )?;
    // Replacing an existing file is intended: the save dialog already asked.
    write_private_replacing(path.as_ref(), &output)?;
    Ok(entry_count)
}

/// Encrypt a serialized document into the `.ashy` container:
/// magic | salt | t | m | p (little-endian u32) | nonce | AES-GCM ciphertext.
fn encrypt_document(
    plaintext: &[u8],
    export_password: &str,
    time_cost: u32,
    memory_kib: u32,
    parallelism: u32,
) -> Result<Vec<u8>> {
    let mut salt = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let key = derive_key(export_password, &salt, time_cost, memory_kib, parallelism)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key.as_slice()));
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|error| Error::Crypto(format!("ashy export encrypt: {error}")))?;

    let mut output = Vec::with_capacity(MAGIC.len() + SALT_LEN + 12 + NONCE_LEN + ciphertext.len());
    output.extend_from_slice(MAGIC);
    output.extend_from_slice(&salt);
    output.extend_from_slice(&time_cost.to_le_bytes());
    output.extend_from_slice(&memory_kib.to_le_bytes());
    output.extend_from_slice(&parallelism.to_le_bytes());
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

/// Decrypt the `.ashy` file at `path` into its export document.
///
/// # Errors
/// `Io` when `path` cannot be read; `InvalidInput` when the file is too large,
/// truncated or not an `.ashy` file, or its Argon2 costs are unsafe; `Crypto`
/// when `export_password` is wrong or the file is corrupt; `Json` when the
/// content is malformed; `UnsupportedCryptoVersion` when the document version
/// is unknown.
pub fn read_export(path: impl AsRef<Path>, export_password: &str) -> Result<ExportDocument> {
    let metadata = fs::metadata(path.as_ref())?;
    if metadata.len() > MAX_EXPORT_BYTES {
        return Err(Error::InvalidInput(".ashy file is too large".into()));
    }
    let raw = fs::read(path)?;
    decrypt_document(&raw, export_password)
}

fn decrypt_document(raw: &[u8], export_password: &str) -> Result<ExportDocument> {
    let header_len = MAGIC.len() + SALT_LEN + 12 + NONCE_LEN;
    if raw.len() < header_len + 16 {
        return Err(Error::InvalidInput(".ashy file is truncated".into()));
    }
    if &raw[..MAGIC.len()] != MAGIC {
        return Err(Error::InvalidInput(".ashy magic mismatch".into()));
    }

    let salt_start = MAGIC.len();
    let params_start = salt_start + SALT_LEN;
    let time_cost = read_u32(&raw[params_start..params_start + 4]);
    let memory_kib = read_u32(&raw[params_start + 4..params_start + 8]);
    let parallelism = read_u32(&raw[params_start + 8..params_start + 12]);
    let nonce_start = params_start + 12;
    let key = derive_key(
        export_password,
        &raw[salt_start..params_start],
        time_cost,
        memory_kib,
        parallelism,
    )?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key.as_slice()));
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&raw[nonce_start..nonce_start + NONCE_LEN]),
                &raw[header_len..],
            )
            .map_err(|_| Error::Crypto("ashy import: wrong password or corrupt file".into()))?,
    );
    let document: ExportDocument = serde_json::from_slice(&plaintext)?;
    if !(1..=2).contains(&document.version) {
        return Err(Error::UnsupportedCryptoVersion(i64::from(document.version)));
    }
    Ok(document)
}

/// Decrypt a `.ashy` file into an importable document (entries, folders,
/// favourites and tags).
///
/// # Errors
/// As [`read_export`].
pub fn parse_file(path: impl AsRef<Path>, export_password: &str) -> Result<ParsedImport> {
    Ok(document_to_import(read_export(path, export_password)?))
}

fn document_to_import(document: ExportDocument) -> ParsedImport {
    let mut out = ParsedImport {
        folders: document.folders,
        ..ParsedImport::default()
    };
    for entry in document.entries {
        out.push(ImportCandidate {
            entry: NewEntry {
                item_type: Some(entry.item_type),
                extra: entry.extra,
                title: entry.title,
                username: entry.username,
                url: entry.url,
                password: entry.password,
                notes: entry.notes,
                totp_secret: entry.totp_secret,
                totp_algorithm: Some(entry.totp_algorithm),
                totp_digits: Some(entry.totp_digits),
                totp_period: Some(entry.totp_period),
                category: entry.category,
            },
            favorite: entry.favorite,
            tags: entry.tags,
            history: Vec::new(),
            attachments: Vec::new(),
        });
    }
    out
}

/// Preview importing the `.ashy` file at `path` into `vault`.
///
/// # Errors
/// As [`parse_file`], then `Locked`, `Crypto` or `Sqlite` when `vault` cannot
/// be read.
pub fn preview_file(
    vault: &Vault,
    path: impl AsRef<Path>,
    export_password: &str,
) -> Result<ImportPreview> {
    report::preview(vault, &parse_file(path, export_password)?)
}

/// Merge importable entries, folders, favourites, and tags atomically,
/// skipping exact duplicates. For a lossless whole-vault recovery use
/// [`restore_database`] or [`crate::backup::restore::restore_db_snapshot`].
///
/// # Errors
/// As [`parse_file`], then as [`crate::importers::apply_with`].
pub fn import_into_vault(
    vault: &Vault,
    path: impl AsRef<Path>,
    export_password: &str,
) -> Result<ImportReport> {
    report::apply(vault, parse_file(path, export_password)?)
}

/// Decrypt a `.ashy` file and return its embedded SQLite snapshot.
pub(crate) fn read_snapshot(path: impl AsRef<Path>, export_password: &str) -> Result<Vec<u8>> {
    let document = read_export(path, export_password)?;
    let encoded = document.database_snapshot.ok_or_else(|| {
        Error::InvalidInput("this legacy .ashy file has no complete database snapshot".into())
    })?;
    Ok(STANDARD.decode(encoded)?)
}

/// True when `bytes` start with the `.ashy` magic.
pub(crate) fn has_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// Restore the complete SQLite snapshot to a new path. The destination must
/// not exist and is validated before it becomes visible.
///
/// # Errors
/// As [`read_export`]; also `InvalidInput` when the file has no database
/// snapshot or the snapshot fails its integrity check or lacks the `master` or
/// `passwords` table; `Base64` when the snapshot is not valid base64; `Io` when
/// `destination` exists or cannot be written.
pub fn restore_database(
    export_path: impl AsRef<Path>,
    export_password: &str,
    destination: impl AsRef<Path>,
) -> Result<()> {
    let snapshot = read_snapshot(export_path, export_password)?;
    let destination = destination.as_ref();
    let temporary = unique_temporary_path(destination, "restore");
    write_private_new(&temporary, &snapshot)?;

    let validation = (|| {
        let connection = Connection::open_with_flags(&temporary, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let integrity: String =
            connection.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        if integrity != "ok" {
            return Err(Error::InvalidInput(format!(
                "restored database integrity check failed: {integrity}"
            )));
        }
        for table in ["master", "passwords"] {
            let exists: i64 = connection.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?",
                [table],
                |row| row.get(0),
            )?;
            if exists != 1 {
                return Err(Error::InvalidInput(format!(
                    "restored database is missing the {table} table"
                )));
            }
        }
        Ok(())
    })();
    if let Err(error) = validation {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }

    publish_new(&temporary, destination).map_err(Error::from)
}

fn read_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("four-byte slice"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::vault::UpdateEntry;

    #[test]
    fn full_roundtrip_preserves_metadata_and_database_snapshot() {
        let directory = tempfile::tempdir().unwrap();
        let source_path = directory.path().join("source.db");
        let export_path = directory.path().join("backup.ashy");
        let restored_path = directory.path().join("restored.db");
        let imported_path = directory.path().join("imported.db");

        let mut source = Vault::open(&source_path).unwrap();
        source
            .set_master_password("source master password")
            .unwrap();
        source.create_folder("Work").unwrap();
        let id = source
            .add(NewEntry {
                title: "Example".into(),
                password: "old password".into(),
                category: Some("Work".into()),
                ..NewEntry::default()
            })
            .unwrap();
        source
            .update(
                id,
                UpdateEntry {
                    password: Some("current password".into()),
                    ..UpdateEntry::default()
                },
            )
            .unwrap();
        source.set_favorite(id, true).unwrap();
        source.set_tags(id, &["Important".into()]).unwrap();
        source
            .add_attachment(id, "proof.txt", Some("text/plain"), b"attachment")
            .unwrap();

        assert_eq!(
            export_vault(&source, &export_path, "export password").unwrap(),
            1
        );
        // A second export replaces the file (the save dialog confirmed it).
        assert_eq!(
            export_vault(&source, &export_path, "export password").unwrap(),
            1
        );
        restore_database(&export_path, "export password", &restored_path).unwrap();

        let mut restored = Vault::open(&restored_path).unwrap();
        restored.unlock("source master password").unwrap();
        assert_eq!(
            restored.password_history(id).unwrap()[0].password,
            "old password"
        );
        assert_eq!(restored.list_attachments(id).unwrap().len(), 1);
        assert_eq!(restored.tags_of(id).unwrap(), vec!["Important"]);

        let mut imported = Vault::open(&imported_path).unwrap();
        imported
            .set_master_password("import master password")
            .unwrap();
        assert_eq!(
            import_into_vault(&imported, &export_path, "export password")
                .unwrap()
                .imported,
            1
        );
        let again = import_into_vault(&imported, &export_path, "export password").unwrap();
        assert_eq!((again.imported, again.duplicates), (0, 1));
        let imported_entry = imported.list(None).unwrap().remove(0);
        assert!(imported_entry.favorite);
        assert_eq!(
            imported.tags_of(imported_entry.id).unwrap(),
            vec!["Important"]
        );
        assert!(imported.categories().unwrap().contains(&"Work".into()));
    }

    #[test]
    fn rejects_unsafe_header_parameters_before_derivation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bad.ashy");
        let mut bytes = vec![0u8; MAGIC.len() + SALT_LEN + 12 + NONCE_LEN + 16];
        bytes[..MAGIC.len()].copy_from_slice(MAGIC);
        let params = MAGIC.len() + SALT_LEN;
        bytes[params..params + 4].copy_from_slice(&(MAX_ARGON2_T + 1).to_le_bytes());
        bytes[params + 4..params + 8].copy_from_slice(&ARGON2_M_KIB.to_le_bytes());
        bytes[params + 8..params + 12].copy_from_slice(&ARGON2_P.to_le_bytes());
        write_private_new(&path, &bytes).unwrap();
        assert!(matches!(
            read_export(&path, "password"),
            Err(Error::InvalidInput(_))
        ));
    }

    /// Cheapest parameters `derive_key` accepts, to keep these tests fast.
    fn tiny_container(plaintext: &[u8]) -> Vec<u8> {
        encrypt_document(plaintext, "password", 1, 8, 1).unwrap()
    }

    fn with_params(
        mut bytes: Vec<u8>,
        time_cost: u32,
        memory_kib: u32,
        parallelism: u32,
    ) -> Vec<u8> {
        let params = MAGIC.len() + SALT_LEN;
        bytes[params..params + 4].copy_from_slice(&time_cost.to_le_bytes());
        bytes[params + 4..params + 8].copy_from_slice(&memory_kib.to_le_bytes());
        bytes[params + 8..params + 12].copy_from_slice(&parallelism.to_le_bytes());
        bytes
    }

    #[test]
    fn hostile_containers_are_errors_not_panics() {
        let document = br#"{"version": 2, "created_at": 0, "entries": []}"#;
        let good = tiny_container(document);
        assert!(decrypt_document(&good, "password").is_ok());
        assert!(matches!(
            decrypt_document(&good, "wrong"),
            Err(Error::Crypto(_))
        ));

        // Truncated at every length up to and including the bare header.
        let header_len = MAGIC.len() + SALT_LEN + 12 + NONCE_LEN;
        for len in [0, 1, MAGIC.len(), header_len, header_len + 15] {
            assert!(matches!(
                decrypt_document(&good[..len], "password"),
                Err(Error::InvalidInput(_))
            ));
        }
        // Truncated ciphertext (tag cut off).
        assert!(decrypt_document(&good[..good.len() - 1], "password").is_err());

        let mut wrong_magic = good.clone();
        wrong_magic[0] ^= 0xff;
        assert!(matches!(
            decrypt_document(&wrong_magic, "password"),
            Err(Error::InvalidInput(_))
        ));

        for (t, m, p) in [
            (0, 8, 1),
            (1, 0, 1),
            (1, 8, 0),
            (0, 0, 0),
            (MAX_ARGON2_T + 1, 8, 1),
            (1, MAX_ARGON2_M_KIB + 1, 1),
            (1, 8 * (MAX_ARGON2_P + 1), MAX_ARGON2_P + 1),
            (u32::MAX, u32::MAX, u32::MAX),
            (1, 7, 1),
        ] {
            assert!(
                matches!(
                    decrypt_document(&with_params(good.clone(), t, m, p), "password"),
                    Err(Error::InvalidInput(_))
                ),
                "t={t} m={m} p={p}"
            );
        }

        let mut tampered_tag = good.clone();
        *tampered_tag.last_mut().unwrap() ^= 0x01;
        assert!(matches!(
            decrypt_document(&tampered_tag, "password"),
            Err(Error::Crypto(_))
        ));
        let mut tampered_body = good.clone();
        tampered_body[header_len] ^= 0x01;
        assert!(decrypt_document(&tampered_body, "password").is_err());
        let mut tampered_salt = good;
        tampered_salt[MAGIC.len()] ^= 0x01;
        assert!(decrypt_document(&tampered_salt, "password").is_err());

        // Authentic but malformed or unsupported content.
        assert!(matches!(
            decrypt_document(&tiny_container(b"not json"), "password"),
            Err(Error::Json(_))
        ));
        assert!(matches!(
            decrypt_document(
                &tiny_container(br#"{"version": 9, "created_at": 0, "entries": []}"#),
                "password"
            ),
            Err(Error::UnsupportedCryptoVersion(9))
        ));
    }

    #[test]
    fn huge_parallelism_is_rejected_without_overflow() {
        assert!(matches!(
            derive_key("password", &[0u8; SALT_LEN], 3, ARGON2_M_KIB, u32::MAX),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            derive_key("password", &[0u8; SALT_LEN], 3, ARGON2_M_KIB, 0),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn export_to_existing_path_replaces_and_leaves_no_temporaries() {
        let directory = tempfile::tempdir().unwrap();
        let mut vault = Vault::open(directory.path().join("v.db")).unwrap();
        vault.set_master_password("source master password").unwrap();
        vault
            .add(NewEntry {
                title: "E".into(),
                password: "p".into(),
                ..NewEntry::default()
            })
            .unwrap();
        let out_dir = tempfile::tempdir().unwrap();
        let out = out_dir.path().join("x.ashy");
        fs::write(&out, b"previous").unwrap();
        export_vault(&vault, &out, "pw").unwrap();
        assert!(read_export(&out, "pw").is_ok());
        assert_eq!(fs::read_dir(out_dir.path()).unwrap().count(), 1);
        assert!(read_snapshot(&out, "wrong").is_err());
    }
}
