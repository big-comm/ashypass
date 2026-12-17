use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("database not unlocked")]
    Locked,

    #[error("invalid master password")]
    InvalidMasterPassword,

    /// The key (from quick unlock or a cached session) does not open this
    /// vault — e.g. the database was restored or its master password was
    /// changed elsewhere. The caller should ask for the master password.
    #[error("the saved unlock key does not match this vault; enter the master password")]
    KeyMismatch,

    #[error("master password already set")]
    MasterAlreadySet,

    #[error("crypto: {0}")]
    Crypto(String),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("base64: {0}")]
    Base64(#[from] base64::DecodeError),

    #[error("json: {0}")]
    Json(#[from] serde_json::Error),

    #[error("argon2: {0}")]
    Argon2(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("unsupported crypto version: {0}")]
    UnsupportedCryptoVersion(i64),

    /// A Nextcloud sync would delete `count` of the `mapped` synced entries
    /// locally at once. Refused until the user confirms with
    /// `nextcloud_engine::approve_mass_delete`.
    #[error(
        "{count} of the {mapped} entries previously synced are missing on the server; \
         refusing to delete that many locally without confirmation"
    )]
    MassDelete { count: usize, mapped: usize },

    /// Protected folders need gocryptfs, gocryptfs-xray and fusermount3.
    #[error("gocryptfs is not installed")]
    GocryptfsMissing,

    /// The key does not open this protected folder.
    #[error("the key does not open this protected folder")]
    WrongFolderKey,

    /// A protected folder cannot lock while programs keep files open in it.
    #[error("the folder is in use by: {}", programs.join(", "))]
    FolderInUse { programs: Vec<String> },

    /// A folder to protect holds sockets, pipes or device files, which
    /// gocryptfs cannot store encrypted. `paths` lists every one of them.
    #[error(
        "special files cannot be encrypted: {}",
        paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ")
    )]
    SpecialFiles { paths: Vec<std::path::PathBuf> },

    /// A folder to protect holds files or folders the person cannot read,
    /// or folders of another user they cannot empty. `paths` lists every
    /// one of them.
    #[error(
        "no permission to move: {}",
        paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ")
    )]
    NoAccess { paths: Vec<std::path::PathBuf> },

    /// The folder is on a drive whose file system ignores permissions, so a
    /// locked folder there would stay writable.
    #[error("a {file_system} drive cannot keep a locked folder read-only")]
    PermissionsIgnored { file_system: String },

    /// An external program exited with an error.
    #[error("{program} failed: {message}")]
    ToolFailed {
        program: String,
        status: Option<i32>,
        message: String,
    },

    #[error("{0}")]
    Other(String),
}

impl From<argon2::password_hash::Error> for Error {
    fn from(e: argon2::password_hash::Error) -> Self {
        Error::Argon2(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
