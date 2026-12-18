//! Folders whose files gocryptfs keeps encrypted.
//!
//! A protected folder `Docs` keeps its encrypted files in the hidden sibling
//! `.Docs.ashypass`, so they stay on the same disk, in the same backups and
//! the same cloud folder as `Docs` itself. Opening mounts the decrypted view
//! on `Docs`; locking unmounts it. The vault keeps the folder's
//! [`FolderSecrets`]: its random password, a copy of `gocryptfs.conf` put
//! back when the file is lost, and the master key, the recovery key a person
//! can use with gocryptfs alone.
//!
//! Protecting a folder that already has files moves each file into the
//! encrypted view and deletes the original only once the copy is on disk, so
//! an interrupted run loses nothing and the next [`open`] finishes it.
//!
//! Opening, locking and removing the protection of one folder run one at a
//! time: the vault opening a folder while the file manager asks for it too
//! must not mount it twice or change the encrypted folder through the other
//! call's mount.

use crate::{Error, Result};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::io::Write as _;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Condvar, Mutex, PoisonError};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Folders with an operation under way in this process.
static BUSY: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
/// Signalled whenever a folder leaves [`BUSY`].
static BUSY_DONE: Condvar = Condvar::new();

/// Holds `mount` for one operation; dropping it lets the next one run.
struct Exclusive(PathBuf);

/// Wait until no other operation runs on `mount`, then hold it.
fn exclusive(mount: &Path) -> Exclusive {
    let mut busy = BUSY.lock().unwrap_or_else(PoisonError::into_inner);
    while busy.iter().any(|held| held == mount) {
        busy = BUSY_DONE.wait(busy).unwrap_or_else(PoisonError::into_inner);
    }
    busy.push(mount.to_path_buf());
    Exclusive(mount.to_path_buf())
}

impl Drop for Exclusive {
    fn drop(&mut self) {
        let mut busy = BUSY.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(index) = busy.iter().position(|held| *held == self.0) {
            busy.swap_remove(index);
        }
        drop(busy);
        BUSY_DONE.notify_all();
    }
}

/// Suffix of the hidden folder that holds the encrypted files.
pub const CIPHER_SUFFIX: &str = ".ashypass";
/// The file gocryptfs writes into an encrypted folder.
const GOCRYPTFS_CONF: &str = "gocryptfs.conf";
/// gocryptfs's exit status for a wrong password.
const EXIT_WRONG_PASSWORD: i32 = 12;
/// A gocryptfs master key: 32 bytes, written as 64 hex digits.
const MASTER_KEY_HEX_LEN: usize = 64;

/// The text left in a locked folder, telling what happened to its files.
pub struct Placeholder<'a> {
    pub file_name: &'a str,
    pub text: &'a str,
}

/// How far protecting or unprotecting a folder got, in files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub done: usize,
    pub total: usize,
}

/// What opens one protected folder. gocryptfs mounts with a master key
/// without checking it, so folders open with `password`, which it checks;
/// `master_key` is only shown to the person for recovery.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct FolderSecrets {
    pub password: String,
    pub master_key: String,
    /// `gocryptfs.conf` as created.
    pub conf: String,
}

/// A folder made ready to protect: its encrypted sibling exists and
/// `secrets` open it. Save `secrets` before calling [`finish_protecting`],
/// which starts moving files in.
pub struct Prepared {
    pub mount: PathBuf,
    pub cipher: PathBuf,
    pub secrets: FolderSecrets,
}

/// Where the encrypted files of `mount` are kept.
///
/// # Errors
/// `InvalidInput` when `mount` has no parent or no final name.
pub fn cipher_dir_for(mount: &Path) -> Result<PathBuf> {
    let (Some(parent), Some(name)) = (mount.parent(), mount.file_name()) else {
        return Err(Error::InvalidInput(format!(
            "not a folder that can be protected: {}",
            mount.display()
        )));
    };
    let mut hidden = OsString::from(".");
    hidden.push(name);
    hidden.push(CIPHER_SUFFIX);
    Ok(parent.join(hidden))
}

/// `path` is named like the encrypted sibling of a protected folder.
fn is_cipher_dir_name(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    path.file_name().is_some_and(|name| {
        let name = name.as_bytes();
        name.len() > CIPHER_SUFFIX.len() + 1
            && name.starts_with(b".")
            && name.ends_with(CIPHER_SUFFIX.as_bytes())
    })
}

/// gocryptfs, its master key reader and the FUSE unmount tool are installed.
pub fn tools_available() -> bool {
    ["gocryptfs", "gocryptfs-xray", "fusermount3"]
        .iter()
        .all(|tool| find_in_path(tool).is_some())
}

fn find_in_path(tool: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(tool))
        .find(|path| path.is_file())
}

/// `mount` shows the decrypted files of a gocryptfs folder now.
///
/// # Errors
/// `Io` when the mount table cannot be read.
pub fn is_open(mount: &Path) -> Result<bool> {
    let table = std::fs::read_to_string("/proc/self/mountinfo")?;
    let open = gocryptfs_mount_points(&table).any(|point| point == mount);
    Ok(open)
}

/// Mount points of gocryptfs file systems in a `/proc/self/mountinfo` text.
fn gocryptfs_mount_points(table: &str) -> impl Iterator<Item = PathBuf> + '_ {
    table.lines().filter_map(|line| {
        let (fields, rest) = line.split_once(" - ")?;
        if rest.split(' ').next()? != "fuse.gocryptfs" {
            return None;
        }
        fields.split(' ').nth(4).map(unescape_mount_field)
    })
}

/// The kernel writes space, tab, newline and backslash in mount paths as
/// three octal digits after a backslash.
fn unescape_mount_field(field: &str) -> PathBuf {
    use std::os::unix::ffi::OsStringExt as _;
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        let octal = bytes
            .get(index + 1..index + 4)
            .filter(|_| byte == b'\\')
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        if let Some(decoded) = octal {
            out.push(decoded);
            index += 4;
        } else {
            out.push(byte);
            index += 1;
        }
    }
    PathBuf::from(OsString::from_vec(out))
}

/// Create the encrypted sibling of `mount` and its key. Nothing in `mount`
/// moves yet.
///
/// # Errors
/// `InvalidInput` when `mount` is not a plain folder of its file system or
/// is protected already; `GocryptfsMissing`; `ToolFailed` or `Io` when
/// gocryptfs fails.
pub fn prepare(mount: &Path) -> Result<Prepared> {
    let mount = mount.canonicalize()?;
    refuse_unprotectable(&mount)?;
    let cipher = cipher_dir_for(&mount)?;
    if cipher.exists() {
        return Err(Error::InvalidInput(format!(
            "already protected: {}",
            mount.display()
        )));
    }
    if !tools_available() {
        return Err(Error::GocryptfsMissing);
    }
    std::fs::DirBuilder::new().mode(0o700).create(&cipher)?;
    match init_cipher(&mount, &cipher) {
        Ok(secrets) => Ok(Prepared {
            mount,
            cipher,
            secrets,
        }),
        Err(error) => {
            // Only what this call created: the folder and gocryptfs's two
            // files, before anything was encrypted into it.
            let _ = std::fs::remove_dir_all(&cipher);
            Err(error)
        }
    }
}

impl Prepared {
    /// Undo [`prepare`] when its secrets could not be saved: nothing was
    /// encrypted into the hidden folder yet.
    ///
    /// # Errors
    /// `Io` when the hidden folder cannot be removed.
    pub fn discard(self) -> Result<()> {
        std::fs::remove_dir_all(&self.cipher)?;
        Ok(())
    }
}

fn init_cipher(mount: &Path, cipher: &Path) -> Result<FolderSecrets> {
    // Random and long, so scrypt's cost protects nothing and only slows
    // every opening: its lowest setting.
    let mut random = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(random.as_mut());
    let password = Zeroizing::new(hex::encode(random.as_ref()));
    run_with_secret(
        Command::new("gocryptfs")
            .args(["-init", "-q", "-scryptn", "10", "--"])
            .arg(cipher),
        &password,
    )?;
    let key = run_with_secret(
        Command::new("gocryptfs-xray")
            .arg("-dumpmasterkey")
            .arg(cipher.join(GOCRYPTFS_CONF)),
        &password,
    )?;
    let master_key = Zeroizing::new(key.trim().to_string());
    if master_key.len() != MASTER_KEY_HEX_LEN || !master_key.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Error::Other("gocryptfs gave no master key".into()));
    }
    let conf = std::fs::read_to_string(cipher.join(GOCRYPTFS_CONF))?;
    // The decrypted view shows the permissions of the encrypted root.
    let mode = std::fs::metadata(mount)?.permissions().mode() & 0o7777;
    std::fs::set_permissions(cipher, std::fs::Permissions::from_mode(mode | 0o700))?;
    Ok(FolderSecrets {
        password: password.to_string(),
        master_key: master_key.to_string(),
        conf,
    })
}

fn refuse_unprotectable(mount: &Path) -> Result<()> {
    let refuse = |why: &str| Err(Error::InvalidInput(format!("{why}: {}", mount.display())));
    let meta = std::fs::symlink_metadata(mount)?;
    if !meta.is_dir() {
        return refuse("not a folder");
    }
    if dirs::home_dir().is_some_and(|home| home == mount) {
        return refuse("the home folder cannot be protected");
    }
    let Some(parent) = mount.parent() else {
        return refuse("the root folder cannot be protected");
    };
    if std::fs::metadata(parent)?.dev() != meta.dev() {
        return refuse("a mounted drive cannot be protected as a folder");
    }
    if is_open(mount)? {
        return refuse("already protected");
    }
    if is_cipher_dir_name(mount) {
        return refuse("the encrypted files of a protected folder cannot be protected");
    }
    let table = std::fs::read_to_string("/proc/self/mountinfo")?;
    if gocryptfs_mount_points(&table).any(|point| mount.starts_with(point)) {
        return refuse("a folder inside a protected folder cannot be protected");
    }
    if let Some(kind) = file_system_of(&table, mount) {
        if WITHOUT_PERMISSIONS.contains(&kind) {
            return Err(Error::PermissionsIgnored {
                file_system: kind.to_owned(),
            });
        }
    }
    Ok(())
}

/// File systems that ignore permissions: a locked folder on them stays
/// writable. `fuseblk` is how NTFS-3G mounts.
const WITHOUT_PERMISSIONS: [&str; 6] = ["vfat", "msdos", "exfat", "ntfs", "ntfs3", "fuseblk"];

/// Type of the file system `path` is on, from a `/proc/self/mountinfo`
/// text: the deepest mount point holding it.
fn file_system_of<'a>(table: &'a str, path: &Path) -> Option<&'a str> {
    let mut found: Option<(PathBuf, &str)> = None;
    for line in table.lines() {
        let Some((fields, rest)) = line.split_once(" - ") else {
            continue;
        };
        let (Some(point), Some(kind)) = (fields.split(' ').nth(4), rest.split(' ').next()) else {
            continue;
        };
        let point = unescape_mount_field(point);
        let deeper = found
            .as_ref()
            .is_none_or(|(best, _)| point.as_os_str().len() >= best.as_os_str().len());
        if path.starts_with(&point) && deeper {
            found = Some((point, kind));
        }
    }
    found.map(|(_, kind)| kind)
}

/// Move the files of `prepared.mount` into its encrypted sibling, leave
/// `placeholder` in the locked folder and open it. Call it again after an
/// interruption: files already moved stay where they are.
///
/// # Errors
/// As [`open`].
pub fn finish_protecting(
    prepared: &Prepared,
    placeholder: &Placeholder<'_>,
    progress: &mut dyn FnMut(Progress),
) -> Result<()> {
    open(
        &prepared.cipher,
        &prepared.mount,
        &prepared.secrets,
        placeholder,
        progress,
    )
}

/// Show the decrypted files of `cipher` on `mount`. Files left in the
/// locked `mount`, by an interrupted protection, are moved in first.
///
/// # Errors
/// `WrongFolderKey` when `secrets` do not open `cipher`;
/// `GocryptfsMissing`; `InvalidInput` when the encrypted files are gone;
/// `SpecialFiles` when a file cannot be encrypted; `ToolFailed`; `Io` when
/// a file cannot be moved.
pub fn open(
    cipher: &Path,
    mount: &Path,
    secrets: &FolderSecrets,
    placeholder: &Placeholder<'_>,
    progress: &mut dyn FnMut(Progress),
) -> Result<()> {
    let _held = exclusive(mount);
    if is_open(mount)? {
        return Ok(());
    }
    if !cipher.is_dir() {
        return Err(Error::InvalidInput(format!(
            "the encrypted files are missing: {}",
            cipher.display()
        )));
    }
    if !tools_available() {
        return Err(Error::GocryptfsMissing);
    }
    // Without write access to it, gocryptfs cannot store a single file.
    ensure_owner_access(cipher)?;
    restore_conf(cipher, secrets)?;
    std::fs::create_dir_all(mount)?;
    // fusermount3 mounts only on a folder the user can write to.
    set_writable(mount, true)?;
    // Held across the mount, it still reaches the folder underneath, which
    // stays read-only while open: when a logout or a crash unmounts it, nothing
    // lands there unencrypted.
    let underneath = std::fs::File::open(mount)?;
    let result = encrypt_leftovers(cipher, mount, secrets, placeholder, progress)
        .and_then(|()| mount_with_password(cipher, mount, &secrets.password));
    if result.is_err() {
        set_writable(mount, false)?;
        return result;
    }
    let mode = underneath.metadata()?.permissions().mode();
    underneath.set_permissions(std::fs::Permissions::from_mode(mode & !0o222))?;
    Ok(())
}

/// Give the owner back full access to `dir`. The encrypted folder's mode is
/// the one the decrypted view shows on its root, which may be read-only.
fn ensure_owner_access(dir: &Path) -> Result<()> {
    let mode = std::fs::metadata(dir)?.permissions().mode();
    if mode & 0o700 != 0o700 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode | 0o700))?;
    }
    Ok(())
}

/// Put back a lost `gocryptfs.conf` from the vault's copy.
fn restore_conf(cipher: &Path, secrets: &FolderSecrets) -> Result<()> {
    let path = cipher.join(GOCRYPTFS_CONF);
    if path.exists() {
        return Ok(());
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(&path)?;
    file.write_all(secrets.conf.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn mount_with_password(cipher: &Path, mount: &Path, password: &str) -> Result<()> {
    // `-nonempty`: the locked folder keeps its placeholder, which the
    // decrypted view hides.
    let result = run_with_secret(
        Command::new("gocryptfs")
            .args(["-q", "-nonempty", "--"])
            .arg(cipher)
            .arg(mount),
        password,
    );
    match result {
        Err(Error::ToolFailed {
            status: Some(EXIT_WRONG_PASSWORD),
            ..
        }) => Err(Error::WrongFolderKey),
        other => other.map(drop),
    }
}

/// Moves what an interrupted protection left in the locked `mount` into
/// `cipher` through a temporary mount, and writes the placeholder.
fn encrypt_leftovers(
    cipher: &Path,
    mount: &Path,
    secrets: &FolderSecrets,
    placeholder: &Placeholder<'_>,
    progress: &mut dyn FnMut(Progress),
) -> Result<()> {
    let placeholder_path = mount.join(placeholder.file_name);
    let mut leftovers = false;
    for entry in std::fs::read_dir(mount)? {
        if entry?.path() != placeholder_path {
            leftovers = true;
            break;
        }
    }
    if leftovers {
        let staging = Staging::mount(cipher, &secrets.password)?;
        move_tree(mount, &staging.path, &[&placeholder_path], progress)?;
        staging.unmount()?;
    }
    std::fs::write(&placeholder_path, placeholder.text)?;
    Ok(())
}

/// Make the locked folder `dir` writable or read-only. Refused while it is
/// open: through the mount the change would land on the encrypted folder.
fn set_writable(dir: &Path, writable: bool) -> Result<()> {
    if is_open(dir)? {
        return Err(Error::Other(format!(
            "the folder is open, its permissions stay: {}",
            dir.display()
        )));
    }
    let mode = std::fs::metadata(dir)?.permissions().mode();
    let mode = if writable {
        mode | 0o200
    } else {
        mode & !0o222
    };
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Hide the decrypted files of `mount`. The locked folder is read-only, so
/// nothing new lands there unencrypted.
///
/// # Errors
/// `FolderInUse` with the programs holding files open in it; `ToolFailed`,
/// `Io`.
pub fn lock(mount: &Path) -> Result<()> {
    let _held = exclusive(mount);
    lock_held(mount, true)
}

/// [`lock`] for repeated tries while nobody looks: a folder still in use
/// gives `FolderInUse` without the scan of every process naming who.
///
/// # Errors
/// As [`lock`], with `programs` empty.
pub fn retry_lock(mount: &Path) -> Result<()> {
    let _held = exclusive(mount);
    lock_held(mount, false)
}

fn lock_held(mount: &Path, name_programs: bool) -> Result<()> {
    if !is_open(mount)? {
        // A restart or a power cut unmounts without making it read-only.
        if mount.try_exists()? {
            set_writable(mount, false)?;
        }
        return Ok(());
    }
    match unmount(mount) {
        Err(Error::ToolFailed { .. }) if is_open(mount)? => Err(Error::FolderInUse {
            programs: if name_programs {
                programs_using(mount)
            } else {
                Vec::new()
            },
        }),
        Err(error) => Err(error),
        Ok(()) => set_writable(mount, false),
    }
}

/// How many times an unmount is tried, and the wait between tries.
const UNMOUNT_TRIES: u32 = 5;
const UNMOUNT_RETRY_MS: u64 = 100;

/// Unmount `mount`. fusermount3 refuses while any process holds a file in
/// it, and that includes, for an instant, a child another thread has just
/// started: it holds copies of this process's open files until its program
/// starts. A few short tries cover that instant; a program that really
/// keeps a file open still makes the last try fail.
fn unmount(mount: &Path) -> Result<()> {
    let mut tries = 1;
    loop {
        let result = run(Command::new("fusermount3").args(["-u", "--"]).arg(mount));
        if result.is_ok() || tries == UNMOUNT_TRIES || !is_open(mount)? {
            return result.map(drop);
        }
        tries += 1;
        std::thread::sleep(std::time::Duration::from_millis(UNMOUNT_RETRY_MS));
    }
}

/// Names of the processes with a file or their working folder inside
/// `mount`, sorted, each once. Processes of other users are not readable
/// and cannot hold a user's FUSE mount anyway.
fn programs_using(mount: &Path) -> Vec<String> {
    programs_holding(|target| target.starts_with(mount))
}

/// Names of the processes with an open file or working folder for which
/// `holds` is true, sorted, each once.
fn programs_holding(holds: impl Fn(&Path) -> bool) -> Vec<String> {
    let mut names = std::collections::BTreeSet::new();
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    for process in processes.flatten() {
        let dir = process.path();
        let fds = std::fs::read_dir(dir.join("fd"))
            .into_iter()
            .flatten()
            .flatten();
        let holds = fds
            .map(|fd| fd.path())
            .chain([dir.join("cwd")])
            .filter_map(|link| std::fs::read_link(link).ok())
            .any(|target| holds(&target));
        if !holds {
            continue;
        }
        if let Ok(comm) = std::fs::read_to_string(dir.join("comm")) {
            names.insert(comm.trim().to_string());
        }
    }
    names.into_iter().collect()
}

/// Bring the files of `cipher` back into `mount` unencrypted and delete
/// `cipher`. The folder is locked first.
///
/// # Errors
/// `FolderInUse` when it cannot be locked; `WrongFolderKey`; `Io` when a
/// file cannot be moved. The folder stays protected then, locked again:
/// read-only with its placeholder, `cipher` keeping every file not moved
/// yet, and files already moved out go back in at the next [`open`].
pub fn remove_protection(
    cipher: &Path,
    mount: &Path,
    secrets: &FolderSecrets,
    placeholder: &Placeholder<'_>,
    progress: &mut dyn FnMut(Progress),
) -> Result<()> {
    let _held = exclusive(mount);
    lock_held(mount, true)?;
    set_writable(mount, true)?;
    let result = decrypt_back(cipher, mount, secrets, placeholder, progress);
    if result.is_err() && cipher.exists() {
        let relocked = std::fs::write(mount.join(placeholder.file_name), placeholder.text)
            .map_err(Error::from)
            .and_then(|()| set_writable(mount, false));
        if let Err(error) = relocked {
            log::warn!("{} could not be locked again: {error}", mount.display());
        }
    }
    result
}

/// Turn `mount` back into an ordinary folder after its `cipher` was deleted
/// or moved away: its placeholder goes and it is writable again.
///
/// # Errors
/// `InvalidInput` while `cipher` is still there; `FolderInUse` when it
/// cannot be locked; `Io`.
pub fn release_lost(cipher: &Path, mount: &Path, placeholder: &Placeholder<'_>) -> Result<()> {
    let _held = exclusive(mount);
    if cipher.try_exists()? {
        return Err(Error::InvalidInput(format!(
            "the encrypted files are still there: {}",
            cipher.display()
        )));
    }
    if !mount.try_exists()? {
        return Ok(());
    }
    lock_held(mount, true)?;
    set_writable(mount, true)?;
    match std::fs::remove_file(mount.join(placeholder.file_name)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

fn decrypt_back(
    cipher: &Path,
    mount: &Path,
    secrets: &FolderSecrets,
    placeholder: &Placeholder<'_>,
    progress: &mut dyn FnMut(Progress),
) -> Result<()> {
    match std::fs::remove_file(mount.join(placeholder.file_name)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    // Files cannot be moved out of, nor deleted from, a read-only folder.
    ensure_owner_access(cipher)?;
    restore_conf(cipher, secrets)?;
    let staging = Staging::mount(cipher, &secrets.password)?;
    move_tree(&staging.path, mount, &[], progress)?;
    let emptied = std::fs::read_dir(&staging.path)?.next().is_none();
    staging.unmount()?;
    if !emptied {
        return Err(Error::Other(format!(
            "files are still in {}",
            cipher.display()
        )));
    }
    std::fs::remove_dir_all(cipher)?;
    Ok(())
}

/// A temporary mount of an encrypted folder, to move files in or out while
/// the folder itself stays locked.
struct Staging {
    path: PathBuf,
    mounted: bool,
}

impl Staging {
    fn mount(cipher: &Path, password: &str) -> Result<Self> {
        let base = dirs::runtime_dir().unwrap_or_else(std::env::temp_dir);
        let mut random = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut random);
        let path = base.join(format!(
            "ashypass-staging-{}-{}",
            std::process::id(),
            hex::encode(random)
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        let mut staging = Self {
            path,
            mounted: false,
        };
        mount_with_password(cipher, &staging.path, password)?;
        staging.mounted = true;
        Ok(staging)
    }

    fn unmount(mut self) -> Result<()> {
        unmount(&self.path)?;
        self.mounted = false;
        Ok(())
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        if self.mounted {
            // An error path: detach lazily so no copy holds the mount.
            let _ = Command::new("fusermount3")
                .args(["-u", "-z", "--"])
                .arg(&self.path)
                .status();
        }
        let _ = std::fs::remove_dir(&self.path);
    }
}

/// How many files `folder` holds and their size in bytes, for the person to
/// see before protecting it.
///
/// # Errors
/// `Io`; `SpecialFiles` naming every socket, pipe or device file in it,
/// which cannot be encrypted.
pub fn measure(folder: &Path) -> Result<(usize, u64)> {
    refuse_unprotectable(folder)?;
    let mut entries = Vec::new();
    // Unreadable folders still leave the rest listed, so one refusal names
    // the unreadable files too.
    let unreadable = match collect_entries(folder, &[], &mut entries) {
        Err(Error::NoAccess { paths }) => paths,
        other => other.map(|()| Vec::new())?,
    };
    refuse_unmovable(folder, &entries, unreadable)?;
    let files = entries.iter().filter(|e| !e.is_dir);
    Ok((files.clone().count(), files.map(|e| e.meta.len()).sum()))
}

/// Moving needs every file readable and every folder the person's own, to
/// empty it: found halfway through, either would stop the move with the
/// folder half encrypted.
fn refuse_unmovable(folder: &Path, entries: &[TreeEntry], mut paths: Vec<PathBuf>) -> Result<()> {
    let uid = std::fs::metadata("/proc/self")?.uid();
    if std::fs::metadata(folder)?.uid() != uid {
        paths.push(folder.to_path_buf());
    }
    for entry in entries {
        let movable = if entry.is_dir {
            entry.meta.uid() == uid
        } else {
            entry.meta.file_type().is_symlink() || std::fs::File::open(&entry.path).is_ok()
        };
        if !movable {
            paths.push(entry.path.clone());
        }
    }
    if paths.is_empty() {
        Ok(())
    } else {
        paths.sort();
        Err(Error::NoAccess { paths })
    }
}

/// Move everything under `from` into `to`, except `skip`. Each file is
/// copied and flushed to disk before its original is removed, so an
/// interruption leaves every file in one of the two folders.
fn move_tree(
    from: &Path,
    to: &Path,
    skip: &[&Path],
    progress: &mut dyn FnMut(Progress),
) -> Result<()> {
    let mut entries = Vec::new();
    collect_entries(from, skip, &mut entries)?;
    let total = entries.iter().filter(|e| !e.is_dir).count();
    let mut done = 0;
    let mut made = Vec::new();
    progress(Progress { done, total });
    for entry in &entries {
        let relative = entry
            .path
            .strip_prefix(from)
            .map_err(|_| Error::Other(format!("outside the folder: {}", entry.path.display())))?;
        let target = to.join(relative);
        if entry.is_dir {
            match std::fs::create_dir(&target) {
                Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
                    return Err(error.into());
                }
                _ => {}
            }
            // Its own mode comes last: a read-only folder takes no files.
            ensure_owner_access(&target)?;
            ensure_owner_access(&entry.path)?;
            made.push((target, entry.meta.permissions()));
            continue;
        }
        if entry.meta.file_type().is_symlink() {
            let link = std::fs::read_link(&entry.path)?;
            match std::fs::remove_file(&target) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(error.into());
                }
                _ => {}
            }
            std::os::unix::fs::symlink(link, &target)?;
        } else {
            copy_durably(&entry.path, &target, &entry.meta)?;
        }
        std::fs::remove_file(&entry.path)?;
        done += 1;
        progress(Progress { done, total });
    }
    // Deepest first, so each folder is empty when its turn comes.
    for entry in entries.iter().rev().filter(|e| e.is_dir) {
        std::fs::remove_dir(&entry.path)?;
    }
    for (target, permissions) in made.into_iter().rev() {
        std::fs::set_permissions(target, permissions)?;
    }
    Ok(())
}

struct TreeEntry {
    path: PathBuf,
    meta: std::fs::Metadata,
    is_dir: bool,
}

/// Every entry under `dir`, parents before their children. Device files,
/// sockets and pipes are refused, all of them named in one
/// `SpecialFiles`: they cannot be stored encrypted.
fn collect_entries(dir: &Path, skip: &[&Path], out: &mut Vec<TreeEntry>) -> Result<()> {
    let mut special = Vec::new();
    let mut unreadable = Vec::new();
    let device = std::fs::metadata(dir)?.dev();
    walk(dir, device, skip, out, &mut special, &mut unreadable)?;
    if !unreadable.is_empty() {
        unreadable.sort();
        return Err(Error::NoAccess { paths: unreadable });
    }
    if special.is_empty() {
        Ok(())
    } else {
        special.sort();
        Err(Error::SpecialFiles { paths: special })
    }
}

/// Mounted drives and other protected folders under `dir` are refused: their
/// files belong to another file system or to another folder's key.
fn walk(
    dir: &Path,
    device: u64,
    skip: &[&Path],
    out: &mut Vec<TreeEntry>,
    special: &mut Vec<PathBuf>,
    unreadable: &mut Vec<PathBuf>,
) -> Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            unreadable.push(dir.to_path_buf());
            return Ok(());
        }
        entries => entries?,
    };
    for entry in entries {
        let path = entry?.path();
        if skip.contains(&path.as_path()) {
            continue;
        }
        let meta = std::fs::symlink_metadata(&path)?;
        let kind = meta.file_type();
        if kind.is_dir() {
            if meta.dev() != device {
                return Err(Error::InvalidInput(format!(
                    "a mounted drive or an open protected folder is inside: {}",
                    path.display()
                )));
            }
            if is_cipher_dir_name(&path) {
                return Err(Error::InvalidInput(format!(
                    "another protected folder is inside: {}",
                    path.display()
                )));
            }
            out.push(TreeEntry {
                path: path.clone(),
                meta,
                is_dir: true,
            });
            walk(&path, device, &[], out, special, unreadable)?;
        } else if kind.is_file() || kind.is_symlink() {
            out.push(TreeEntry {
                path,
                meta,
                is_dir: false,
            });
        } else {
            special.push(path);
        }
    }
    Ok(())
}

/// `path` is a socket no program listens on, or a pipe no program has
/// open: a leftover that can be deleted. Device files never are, and
/// anything that cannot be checked counts as in use.
pub fn is_leftover(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt as _;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let kind = meta.file_type();
    if kind.is_socket() {
        // What a program does before reusing a socket path: a refused
        // connection means nobody is listening on it.
        return matches!(
            std::os::unix::net::UnixStream::connect(path),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused
        );
    }
    if kind.is_fifo() {
        // /proc shows open files by their real path.
        let Ok(real) = path.canonicalize() else {
            return false;
        };
        return programs_holding(|target| target == real).is_empty();
    }
    false
}

/// Delete the special files `paths` that [`measure`] found under `folder`.
/// Each is checked again first; if any is outside `folder` or is not a
/// leftover, nothing is deleted.
///
/// # Errors
/// `InvalidInput` naming a file that is not a leftover; `Io`.
pub fn remove_leftovers(folder: &Path, paths: &[PathBuf]) -> Result<()> {
    if let Some(kept) = paths
        .iter()
        .find(|path| !path.starts_with(folder) || !is_leftover(path))
    {
        return Err(Error::InvalidInput(format!(
            "still in use or not a leftover: {}",
            kept.display()
        )));
    }
    for path in paths {
        std::fs::remove_file(path)?;
    }
    Ok(())
}

fn copy_durably(from: &Path, to: &Path, meta: &std::fs::Metadata) -> Result<()> {
    let mut source = std::fs::File::open(from)?;
    // A read-only copy an interrupted move left cannot be opened for writing.
    match std::fs::remove_file(to) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    let mut target = std::fs::File::create_new(to)?;
    std::io::copy(&mut source, &mut target)?;
    target.set_permissions(meta.permissions())?;
    target.set_times(
        std::fs::FileTimes::new()
            .set_accessed(meta.accessed()?)
            .set_modified(meta.modified()?),
    )?;
    // The original is deleted next: the copy must survive a power cut.
    target.sync_all()?;
    if let Some(parent) = to.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Run `command` with `secret` and a newline on its stdin; its stdout.
fn run_with_secret(command: &mut Command, secret: &str) -> Result<String> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(spawn_error)?;
    if let Some(mut stdin) = child.stdin.take() {
        let mut line = Zeroizing::new(secret.as_bytes().to_vec());
        line.push(b'\n');
        stdin.write_all(&line)?;
    }
    finish(child, command)
}

fn run(command: &mut Command) -> Result<String> {
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(spawn_error)?;
    finish(child, command)
}

fn spawn_error(error: std::io::Error) -> Error {
    if error.kind() == std::io::ErrorKind::NotFound {
        Error::GocryptfsMissing
    } else {
        error.into()
    }
}

fn finish(child: std::process::Child, command: &Command) -> Result<String> {
    let output = child.wait_with_output()?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    Err(Error::ToolFailed {
        program: command.get_program().to_string_lossy().into_owned(),
        status: output.status.code(),
        message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cipher_sits_beside_folder() {
        assert_eq!(
            cipher_dir_for(Path::new("/home/a/Docs")).unwrap(),
            PathBuf::from("/home/a/.Docs.ashypass")
        );
        assert!(cipher_dir_for(Path::new("/")).is_err());
    }

    #[test]
    fn mount_table_paths_are_unescaped() {
        let table = "\
558 54 0:112 / /home/a/My\\040Docs rw,nosuid - fuse.gocryptfs /home/a/.My\\040Docs.ashypass rw
559 54 0:113 / /home/a/Other rw - fuse.sshfs host: rw
";
        let points: Vec<_> = gocryptfs_mount_points(table).collect();
        assert_eq!(points, vec![PathBuf::from("/home/a/My Docs")]);
    }

    #[test]
    fn move_keeps_links_and_times() {
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("from");
        let to = dir.path().join("to");
        std::fs::create_dir_all(from.join("sub/deep")).unwrap();
        std::fs::create_dir(&to).unwrap();
        std::fs::write(from.join("a.txt"), "alpha").unwrap();
        std::fs::write(from.join("sub/deep/b.txt"), "beta").unwrap();
        std::fs::write(from.join("keep.txt"), "stays").unwrap();
        std::os::unix::fs::symlink("a.txt", from.join("link")).unwrap();
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        std::fs::File::options()
            .write(true)
            .open(from.join("a.txt"))
            .unwrap()
            .set_modified(old)
            .unwrap();

        let mut seen = Vec::new();
        let keep = from.join("keep.txt");
        move_tree(&from, &to, &[&keep], &mut |p| seen.push(p)).unwrap();

        assert_eq!(std::fs::read_to_string(to.join("a.txt")).unwrap(), "alpha");
        assert_eq!(
            std::fs::read_to_string(to.join("sub/deep/b.txt")).unwrap(),
            "beta"
        );
        assert_eq!(
            std::fs::read_link(to.join("link")).unwrap(),
            Path::new("a.txt")
        );
        assert_eq!(
            std::fs::metadata(to.join("a.txt"))
                .unwrap()
                .modified()
                .unwrap(),
            old
        );
        assert!(!to.join("keep.txt").exists());
        let left: Vec<_> = std::fs::read_dir(&from)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        assert_eq!(left, vec![keep]);
        assert_eq!(seen.last(), Some(&Progress { done: 3, total: 3 }));
    }

    #[test]
    fn move_keeps_read_only_folders() {
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("from");
        let to = dir.path().join("to");
        std::fs::create_dir_all(from.join("ro/inner")).unwrap();
        std::fs::create_dir(&to).unwrap();
        std::fs::write(from.join("ro/inner/a.txt"), "alpha").unwrap();
        let read_only = std::fs::Permissions::from_mode(0o555);
        std::fs::set_permissions(from.join("ro/inner"), read_only.clone()).unwrap();
        std::fs::set_permissions(from.join("ro"), read_only).unwrap();

        move_tree(&from, &to, &[], &mut |_| {}).unwrap();

        assert_eq!(
            std::fs::read_to_string(to.join("ro/inner/a.txt")).unwrap(),
            "alpha"
        );
        for folder in ["ro", "ro/inner"] {
            let mode = std::fs::metadata(to.join(folder))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o555, "{folder}");
        }
        assert!(!from.join("ro").exists());
        std::fs::set_permissions(to.join("ro/inner"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        std::fs::set_permissions(to.join("ro"), std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn copy_replaces_read_only_leftover() {
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("a");
        let to = dir.path().join("b");
        std::fs::write(&from, "new").unwrap();
        std::fs::write(&to, "half").unwrap();
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o444)).unwrap();
        let meta = std::fs::metadata(&from).unwrap();
        copy_durably(&from, &to, &meta).unwrap();
        assert_eq!(std::fs::read_to_string(&to).unwrap(), "new");
    }

    #[test]
    fn nested_protected_folder_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("sub/.Secret.ashypass")).unwrap();
        std::fs::write(dir.path().join("sub/a"), "1").unwrap();
        assert!(matches!(measure(dir.path()), Err(Error::InvalidInput(_))));
        assert!(matches!(
            refuse_unprotectable(&dir.path().join("sub/.Secret.ashypass")),
            Err(Error::InvalidInput(_))
        ));
    }

    #[test]
    fn unmounted_folder_locks_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let mount = dir.path().join("Docs");
        std::fs::create_dir(&mount).unwrap();
        lock(&mount).unwrap();
        let mode = std::fs::metadata(&mount).unwrap().permissions().mode();
        assert_eq!(mode & 0o222, 0);
        lock(&dir.path().join("Gone")).unwrap();
        std::fs::set_permissions(&mount, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn measure_counts_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("a"), "12345").unwrap();
        std::fs::write(dir.path().join("sub/b"), "123").unwrap();
        assert_eq!(measure(dir.path()).unwrap(), (2, 8));
    }

    #[test]
    fn measure_names_unreadable_files() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("readable"), "1").unwrap();
        let secret = dir.path().join("secret");
        std::fs::write(&secret, "2").unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).unwrap();
        std::os::unix::fs::symlink("/nonexistent", dir.path().join("dangling")).unwrap();
        let result = measure(dir.path());
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        match result {
            Err(Error::NoAccess { paths }) => assert_eq!(paths, vec![secret]),
            other => panic!("expected NoAccess, got {other:?}"),
        }
    }

    #[test]
    fn measure_names_unreadable_folders_and_files() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let closed: Vec<_> = ["a", "b"].map(|name| dir.path().join(name)).into();
        for folder in &closed {
            std::fs::create_dir(folder).unwrap();
            std::fs::write(folder.join("f"), "1").unwrap();
            std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let file = dir.path().join("c");
        std::fs::write(&file, "2").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
        let result = measure(dir.path());
        for folder in &closed {
            std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        match result {
            Err(Error::NoAccess { paths }) => {
                assert_eq!(paths, [closed[0].clone(), closed[1].clone(), file]);
            }
            other => panic!("expected NoAccess, got {other:?}"),
        }
    }

    #[test]
    fn file_system_is_the_deepest_mount() {
        let table = "\
22 1 0:21 / / rw - btrfs /dev/sda2 rw
50 22 8:17 / /run/media/a/USB\\040Key rw - vfat /dev/sdb1 rw
51 50 0:40 / /run/media/a/USB\\040Key/inner rw - ext4 /dev/sdc1 rw
";
        let kind = |path: &str| file_system_of(table, Path::new(path));
        assert_eq!(kind("/home/a/Docs"), Some("btrfs"));
        assert_eq!(kind("/run/media/a/USB Key/Docs"), Some("vfat"));
        assert_eq!(kind("/run/media/a/USB Key/inner/x"), Some("ext4"));
        assert_eq!(kind("/run/media/a/USB Keyring"), Some("btrfs"));
    }

    #[test]
    fn special_files_refused_first() {
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("from");
        let to = dir.path().join("to");
        std::fs::create_dir_all(&from).unwrap();
        std::fs::create_dir(&to).unwrap();
        std::fs::write(from.join("a.txt"), "alpha").unwrap();
        let socket = std::os::unix::net::UnixListener::bind(from.join("s.sock")).unwrap();
        assert!(matches!(
            move_tree(&from, &to, &[], &mut |_| {}),
            Err(Error::SpecialFiles { .. })
        ));
        assert!(from.join("a.txt").exists());
        drop(socket);
    }

    #[test]
    fn measure_names_every_special_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("x/y")).unwrap();
        std::fs::write(dir.path().join("a"), "1").unwrap();
        let first = std::os::unix::net::UnixListener::bind(dir.path().join("x/one")).unwrap();
        let second = std::os::unix::net::UnixListener::bind(dir.path().join("x/y/two")).unwrap();
        match measure(dir.path()) {
            Err(Error::SpecialFiles { paths }) => {
                assert_eq!(
                    paths,
                    vec![dir.path().join("x/one"), dir.path().join("x/y/two")]
                );
            }
            other => panic!("expected SpecialFiles, got {other:?}"),
        }
        drop((first, second));
    }

    /// Wait until no process holds the socket at `path`: a child another test
    /// forks keeps a copy of every descriptor until it execs.
    fn wait_until_closed(path: &Path) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !matches!(
            std::os::unix::net::UnixStream::connect(path),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused
        ) {
            assert!(
                std::time::Instant::now() < deadline,
                "{} stays open",
                path.display()
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[test]
    fn only_unused_sockets_and_pipes_are_leftovers() {
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("live");
        let stale = dir.path().join("stale");
        let listener = std::os::unix::net::UnixListener::bind(&live).unwrap();
        // Dropping a listener leaves its socket file behind.
        drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
        wait_until_closed(&stale);
        assert!(!is_leftover(&live));
        assert!(is_leftover(&stale));

        let pipe = dir.path().join("pipe");
        assert!(Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success());
        assert!(is_leftover(&pipe));
        // Opening for reading and writing does not wait for a writer.
        let held = std::fs::File::options()
            .read(true)
            .write(true)
            .open(&pipe)
            .unwrap();
        assert!(!is_leftover(&pipe));
        drop(held);

        let plain = dir.path().join("plain");
        std::fs::write(&plain, "x").unwrap();
        assert!(!is_leftover(&plain));
        assert!(!is_leftover(&dir.path().join("missing")));
        drop(listener);
    }

    #[test]
    fn remove_leftovers_deletes_all_or_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("folder");
        std::fs::create_dir(&folder).unwrap();
        let stale = folder.join("stale");
        let live = folder.join("live");
        drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
        wait_until_closed(&stale);
        let listener = std::os::unix::net::UnixListener::bind(&live).unwrap();

        assert!(remove_leftovers(&folder, &[stale.clone(), live.clone()]).is_err());
        assert!(stale.exists() && live.exists());

        let outside = dir.path().join("outside");
        drop(std::os::unix::net::UnixListener::bind(&outside).unwrap());
        assert!(remove_leftovers(&folder, std::slice::from_ref(&outside)).is_err());
        assert!(outside.exists());

        remove_leftovers(&folder, std::slice::from_ref(&stale)).unwrap();
        assert!(!stale.exists());
        drop(listener);
        wait_until_closed(&live);
        remove_leftovers(&folder, std::slice::from_ref(&live)).unwrap();
        assert_eq!(measure(&folder).unwrap(), (0, 0));
    }

    /// Needs gocryptfs and FUSE: `cargo test -p ashypass-core -- --ignored protect`.
    #[test]
    #[ignore = "needs gocryptfs and /dev/fuse"]
    fn protect_lock_open_and_remove() {
        let dir = tempfile::tempdir().unwrap();
        let mount = dir.path().join("Docs");
        std::fs::create_dir_all(mount.join("sub")).unwrap();
        std::fs::write(mount.join("secret.txt"), "top secret").unwrap();
        std::fs::write(mount.join("sub/b.txt"), "beta").unwrap();
        let placeholder = Placeholder {
            file_name: "LOCKED.txt",
            text: "locked",
        };

        // Discarding a preparation leaves the folder as it was.
        let discarded = prepare(&mount).unwrap();
        let cipher = discarded.cipher.clone();
        discarded.discard().unwrap();
        assert!(!cipher.exists());
        assert!(mount.join("secret.txt").is_file());

        let prepared = prepare(&mount).unwrap();
        let mount = prepared.mount.clone();
        finish_protecting(&prepared, &placeholder, &mut |_| {}).unwrap();
        assert!(is_open(&mount).unwrap());
        assert_eq!(
            std::fs::read_to_string(mount.join("secret.txt")).unwrap(),
            "top secret"
        );

        // A file held open refuses the lock and names the holder.
        let held = std::fs::File::open(mount.join("secret.txt")).unwrap();
        match lock(&mount) {
            Err(Error::FolderInUse { programs }) => assert!(!programs.is_empty()),
            other => panic!("expected FolderInUse, got {other:?}"),
        }
        drop(held);

        lock(&mount).unwrap();
        let locked: Vec<_> = std::fs::read_dir(&mount)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(locked, vec![OsString::from("LOCKED.txt")]);
        assert!(std::fs::write(mount.join("plain.txt"), "x").is_err());

        // A lost gocryptfs.conf comes back from the vault's copy.
        std::fs::remove_file(prepared.cipher.join(GOCRYPTFS_CONF)).unwrap();
        open(
            &prepared.cipher,
            &mount,
            &prepared.secrets,
            &placeholder,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(mount.join("sub/b.txt")).unwrap(),
            "beta"
        );
        lock(&mount).unwrap();

        let mut wrong = prepared.secrets.clone();
        wrong.password = "0".repeat(64);
        assert!(matches!(
            open(&prepared.cipher, &mount, &wrong, &placeholder, &mut |_| {}),
            Err(Error::WrongFolderKey)
        ));
        assert!(!is_open(&mount).unwrap());

        // The recovery key opens the files with gocryptfs alone.
        let recovered = dir.path().join("recovered");
        std::fs::create_dir(&recovered).unwrap();
        run_with_secret(
            Command::new("gocryptfs")
                .args(["-q", "-masterkey=stdin", "--"])
                .arg(&prepared.cipher)
                .arg(&recovered),
            &prepared.secrets.master_key,
        )
        .unwrap();
        let read = std::fs::read_to_string(recovered.join("secret.txt"));
        run(Command::new("fusermount3")
            .args(["-u", "--"])
            .arg(&recovered))
        .unwrap();
        assert_eq!(read.unwrap(), "top secret");

        remove_protection(
            &prepared.cipher,
            &mount,
            &prepared.secrets,
            &placeholder,
            &mut |_| {},
        )
        .unwrap();
        assert!(!prepared.cipher.exists());
        assert_eq!(
            std::fs::read_to_string(mount.join("secret.txt")).unwrap(),
            "top secret"
        );
        assert!(!mount.join("LOCKED.txt").exists());
    }

    const LOCKED: Placeholder<'static> = Placeholder {
        file_name: "LOCKED.txt",
        text: "locked",
    };

    #[test]
    fn lost_cipher_frees_the_folder() {
        let dir = tempfile::tempdir().unwrap();
        let mount = dir.path().join("Docs");
        let cipher = dir.path().join(".Docs.ashypass");
        std::fs::create_dir(&mount).unwrap();
        std::fs::write(mount.join("LOCKED.txt"), "locked").unwrap();
        std::fs::write(mount.join("kept.txt"), "kept").unwrap();
        set_writable(&mount, false).unwrap();
        std::fs::create_dir(&cipher).unwrap();

        assert!(matches!(
            release_lost(&cipher, &mount, &LOCKED),
            Err(Error::InvalidInput(_))
        ));
        assert!(mount.join("LOCKED.txt").exists());

        std::fs::remove_dir(&cipher).unwrap();
        release_lost(&cipher, &mount, &LOCKED).unwrap();
        assert!(!mount.join("LOCKED.txt").exists());
        assert!(mount.join("kept.txt").exists());
        let mode = std::fs::metadata(&mount).unwrap().permissions().mode();
        assert_eq!(mode & 0o200, 0o200);
        release_lost(&cipher, &dir.path().join("Gone"), &LOCKED).unwrap();
    }

    /// A folder protected with `secret.txt` in it, locked.
    fn protected(dir: &Path) -> Prepared {
        let mount = dir.join("Docs");
        std::fs::create_dir(&mount).unwrap();
        std::fs::write(mount.join("secret.txt"), "top secret").unwrap();
        let prepared = prepare(&mount).unwrap();
        finish_protecting(&prepared, &LOCKED, &mut |_| {}).unwrap();
        lock(&prepared.mount).unwrap();
        prepared
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// The vault opening a folder while the file manager asks for it too:
    /// both succeed, and neither changes the permissions of the encrypted
    /// files through the other's mount.
    #[test]
    #[ignore = "needs gocryptfs and /dev/fuse"]
    fn concurrent_opens_keep_the_folder_usable() {
        let dir = tempfile::tempdir().unwrap();
        let prepared = protected(dir.path());
        let mount = prepared.mount.clone();
        let cipher_mode = mode(&prepared.cipher);
        for _ in 0..5 {
            let start = std::sync::Barrier::new(2);
            let results: Vec<_> = std::thread::scope(|scope| {
                let opens: Vec<_> = (0..2)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            open(
                                &prepared.cipher,
                                &prepared.mount,
                                &prepared.secrets,
                                &LOCKED,
                                &mut |_| {},
                            )
                        })
                    })
                    .collect();
                opens.into_iter().map(|t| t.join().unwrap()).collect()
            });
            for result in results {
                result.unwrap();
            }
            assert!(is_open(&mount).unwrap());
            assert_eq!(mode(&prepared.cipher), cipher_mode);
            std::fs::write(mount.join("new.txt"), "new").unwrap();
            std::fs::remove_file(mount.join("new.txt")).unwrap();
            lock(&mount).unwrap();
            assert!(std::fs::write(mount.join("plain.txt"), "x").is_err());
        }
    }

    /// Locking while an opening is under way waits for it, so the folder
    /// ends locked instead of opening after the lock.
    #[test]
    #[ignore = "needs gocryptfs and /dev/fuse"]
    fn lock_during_open_ends_locked() {
        let dir = tempfile::tempdir().unwrap();
        let prepared = protected(dir.path());
        let mount = prepared.mount.clone();
        // Files left in the locked folder make the opening slower.
        set_writable(&mount, true).unwrap();
        for index in 0..200 {
            std::fs::write(mount.join(format!("left-{index}.txt")), "x").unwrap();
        }
        set_writable(&mount, false).unwrap();
        let (started_tx, started) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let opening = scope.spawn(move || {
                open(
                    &prepared.cipher,
                    &prepared.mount,
                    &prepared.secrets,
                    &LOCKED,
                    &mut |_| {
                        let _ = started_tx.send(());
                    },
                )
            });
            // The opening is moving files: the lock comes in the middle.
            started.recv().unwrap();
            lock(&mount).unwrap();
            opening.join().unwrap().unwrap();
        });
        assert!(!is_open(&mount).unwrap());
        assert!(std::fs::write(mount.join("plain.txt"), "x").is_err());
    }

    /// The encrypted folder read-only and a file put into the locked folder
    /// unencrypted: opening repairs the permissions and encrypts the file.
    #[test]
    #[ignore = "needs gocryptfs and /dev/fuse"]
    fn open_repairs_a_read_only_encrypted_folder() {
        let dir = tempfile::tempdir().unwrap();
        let prepared = protected(dir.path());
        let mount = prepared.mount.clone();
        std::fs::set_permissions(&prepared.cipher, std::fs::Permissions::from_mode(0o555)).unwrap();
        set_writable(&mount, true).unwrap();
        std::fs::remove_file(mount.join(LOCKED.file_name)).unwrap();
        std::fs::write(mount.join("codes.txt"), "codes").unwrap();
        set_writable(&mount, false).unwrap();

        open(
            &prepared.cipher,
            &mount,
            &prepared.secrets,
            &LOCKED,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(mount.join("codes.txt")).unwrap(),
            "codes"
        );
        assert_eq!(mode(&prepared.cipher) & 0o700, 0o700);
        lock(&mount).unwrap();
        let locked: Vec<_> = std::fs::read_dir(&mount)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(locked, vec![OsString::from(LOCKED.file_name)]);
    }

    /// Removing the protection of a folder whose encrypted folder is read
    /// only still deletes the encrypted folder.
    #[test]
    #[ignore = "needs gocryptfs and /dev/fuse"]
    fn removal_handles_a_read_only_encrypted_folder() {
        let dir = tempfile::tempdir().unwrap();
        let prepared = protected(dir.path());
        std::fs::set_permissions(&prepared.cipher, std::fs::Permissions::from_mode(0o555)).unwrap();
        remove_protection(
            &prepared.cipher,
            &prepared.mount,
            &prepared.secrets,
            &LOCKED,
            &mut |_| {},
        )
        .unwrap();
        assert!(!prepared.cipher.exists());
        assert_eq!(
            std::fs::read_to_string(prepared.mount.join("secret.txt")).unwrap(),
            "top secret"
        );
    }

    /// A removal that fails leaves the folder protected and locked: read
    /// only, with its placeholder, its files still encrypted.
    #[test]
    #[ignore = "needs gocryptfs and /dev/fuse"]
    fn lost_mount_leaves_folder_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let prepared = protected(dir.path());
        let mount = prepared.mount.clone();
        open(
            &prepared.cipher,
            &mount,
            &prepared.secrets,
            &LOCKED,
            &mut |_| {},
        )
        .unwrap();
        // What a logout does: the mount goes at once, Ashy Pass never locks it.
        run(Command::new("fusermount3").args(["-u", "-z"]).arg(&mount)).unwrap();
        assert!(!is_open(&mount).unwrap());
        assert!(std::fs::write(mount.join("plain.txt"), "x").is_err());
        open(
            &prepared.cipher,
            &mount,
            &prepared.secrets,
            &LOCKED,
            &mut |_| {},
        )
        .unwrap();
        assert!(mount.join("secret.txt").is_file());
        lock(&mount).unwrap();
    }

    #[test]
    #[ignore = "needs gocryptfs and /dev/fuse"]
    fn failed_removal_leaves_the_folder_locked() {
        let dir = tempfile::tempdir().unwrap();
        let prepared = protected(dir.path());
        let mount = prepared.mount.clone();
        let mut wrong = prepared.secrets.clone();
        wrong.password = "0".repeat(64);
        assert!(remove_protection(&prepared.cipher, &mount, &wrong, &LOCKED, &mut |_| {}).is_err());
        assert!(prepared.cipher.join(GOCRYPTFS_CONF).is_file());
        assert!(mount.join(LOCKED.file_name).is_file());
        assert!(!mount.join("secret.txt").exists());
        assert!(std::fs::write(mount.join("plain.txt"), "x").is_err());
        open(
            &prepared.cipher,
            &mount,
            &prepared.secrets,
            &LOCKED,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(mount.join("secret.txt")).unwrap(),
            "top secret"
        );
        lock(&mount).unwrap();
    }
}
