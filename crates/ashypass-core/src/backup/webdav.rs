//! WebDAV / Nextcloud backup backend.
//!
//! Uses HTTP Basic auth (or an app-password) over HTTPS. Designed for the
//! Nextcloud `remote.php/dav/files/<user>/...` path layout but works against
//! any RFC 4918 server (ownCloud, FastMail Files, Apache mod_dav, etc.).
//!
//! Credentials are stored in Secret Service when available. The JSON config
//! remains chmod 0600 and is used as a legacy fallback on sessions without a
//! desktop keyring.

use crate::backup::files::{check_content_length, write_stream_new, MAX_DOWNLOAD_BYTES};
use crate::sync::nextcloud_passwords::error_chain;
use crate::{Error, Result};
use reqwest::blocking::Client;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct WebdavConfig {
    /// Full base URL including any per-user prefix. Trailing slash optional.
    /// e.g. `https://cloud.example.com/remote.php/dav/files/alice`
    pub base_url: String,
    pub username: String,
    pub password: String,
    /// Sub-folder under `base_url` where backups go. Defaults to
    /// `AshyPass Backups`. Will be created on demand.
    pub folder: String,
}

const PASSWORD_SECRET_KIND: &str = "webdav-password";
const PASSWORD_SECRET_LABEL: &str = "Ashy Pass — WebDAV password";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebdavFile {
    pub name: String,
    pub href: String,
    pub modified: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct WebdavService {
    pub config: Option<WebdavConfig>,
}

impl WebdavService {
    pub fn new() -> Self {
        Self {
            config: Self::load_config(),
        }
    }

    pub fn is_logged_in(&self) -> bool {
        self.config.is_some()
    }

    /// Persist new config to disk after a successful PROPFIND check.
    ///
    /// # Errors
    /// `InvalidInput` when the server URL is not HTTPS (a loopback host may use
    /// HTTP) or carries credentials or a fragment, `Other` when the server
    /// cannot be reached or rejects the sign-in, `Json` or `Io` when the
    /// configuration cannot be saved.
    pub fn login(&mut self, mut cfg: WebdavConfig) -> Result<()> {
        cfg.base_url = crate::server_url::normalize(&cfg.base_url);
        validate_server_url(&cfg.base_url)?;
        if cfg.folder.trim().is_empty() {
            cfg.folder = "AshyPass Backups".into();
        }
        // Smoke-test: PROPFIND on the base URL.
        let client = http_client()?;
        let resp = client
            .request(propfind(), &cfg.base_url)
            .basic_auth(&cfg.username, Some(&cfg.password))
            .header("Depth", "0")
            .header("Content-Type", "application/xml")
            .body(PROPFIND_BODY)
            .send()
            .map_err(|e| Error::Other(format!("webdav probe: {e}")))?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(Error::Other(format!("webdav login failed: HTTP {status}")));
        }
        Self::save_config(&cfg)?;
        self.config = Some(cfg);
        Ok(())
    }

    /// Forget the saved account: delete its config file and keyring password.
    ///
    /// # Errors
    /// `Io` when the config file cannot be removed.
    pub fn logout(&mut self) -> Result<()> {
        self.config = None;
        let path = Self::config_path();
        if path.exists() {
            fs::remove_file(path)?;
        }
        let _ = crate::keyring::delete_named_secret(PASSWORD_SECRET_KIND);
        Ok(())
    }

    fn require(&self) -> Result<&WebdavConfig> {
        self.config
            .as_ref()
            .ok_or_else(|| Error::Other("not signed in to WebDAV".into()))
    }

    fn folder_url(&self) -> Result<String> {
        let cfg = self.require()?;
        Ok(format!(
            "{}/{}",
            cfg.base_url,
            url_escape_path(&normalize_folder(&cfg.folder))
        ))
    }

    /// Create the configured sub-folder (and any missing parents, for
    /// nested names like `Backups/AshyPass`) if it doesn't already exist.
    /// Servers return 405 for an existing collection, which we ignore; a
    /// 409 means a parent is missing, so parents are created first.
    ///
    /// # Errors
    /// `Other` when not signed in, or as [`WebdavService::upload`] for a
    /// request that fails, or when a folder cannot be created (any status
    /// except 201 and 405).
    ///
    /// # Panics
    /// Never: `MKCOL` is a valid HTTP method name.
    pub fn ensure_folder(&self) -> Result<()> {
        let cfg = self.require()?;
        let client = http_client()?;
        for prefix in folder_prefixes(&cfg.folder) {
            let url = format!("{}/{}", cfg.base_url, url_escape_path(&prefix));
            let resp = client
                .request(Method::from_bytes(b"MKCOL").expect("valid method"), &url)
                .basic_auth(&cfg.username, Some(&cfg.password))
                .send()
                .map_err(|e| Error::Other(format!("webdav mkcol: {e}")))?;
            let status = resp.status().as_u16();
            // 201 created, 405 already exists — both fine.
            if status != 201 && status != 405 {
                return Err(Error::Other(format!(
                    "webdav mkcol {prefix}: HTTP {status}"
                )));
            }
        }
        Ok(())
    }

    /// Upload the file `local` as `remote_name` into the configured folder.
    ///
    /// # Errors
    /// `Other` when not signed in, the HTTP client cannot be built, the server
    /// cannot be reached or it answers with a non-2xx status, `Io` when `local`
    /// cannot be opened.
    pub fn upload(&self, local: impl AsRef<Path>, remote_name: &str) -> Result<()> {
        let cfg = self.require()?;
        let folder = self.folder_url()?;
        let url = format!("{folder}/{}", url_escape_path(remote_name));
        let file = fs::File::open(local.as_ref())?;
        let len = file.metadata()?.len();
        // A known length lets the server reject a truncated upload instead
        // of storing a short file (chunked bodies cannot be checked).
        let body = reqwest::blocking::Body::sized(file, len);
        let client = http_client()?;
        let resp = client
            .put(&url)
            .timeout(TRANSFER_TIMEOUT)
            .basic_auth(&cfg.username, Some(&cfg.password))
            .body(body)
            .send()
            .map_err(|e| Error::Other(format!("webdav put: {e}")))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(Error::Other(format!("webdav put: HTTP {status}")));
        }
        Ok(())
    }

    /// List the files of the configured folder; a folder that does not exist lists as empty.
    ///
    /// # Errors
    /// `Other` as [`WebdavService::upload`], `InvalidInput` when the listing is
    /// larger than 16 MiB, `Io` when the response cannot be read.
    pub fn list_backups(&self) -> Result<Vec<WebdavFile>> {
        let cfg = self.require()?;
        let url = self.folder_url()?;
        let client = http_client()?;
        let mut resp = client
            .request(propfind(), &url)
            .basic_auth(&cfg.username, Some(&cfg.password))
            .header("Depth", "1")
            .header("Content-Type", "application/xml")
            .body(PROPFIND_BODY)
            .send()
            .map_err(|e| Error::Other(format!("webdav propfind: {e}")))?;
        let status = resp.status().as_u16();
        // 404 = folder doesn't exist yet, treat as empty.
        if status == 404 {
            return Ok(Vec::new());
        }
        if !(200..300).contains(&status) {
            return Err(Error::Other(format!("webdav propfind: HTTP {status}")));
        }
        const MAX_PROPFIND_BYTES: u64 = 16 * 1024 * 1024;
        if resp
            .content_length()
            .is_some_and(|size| size > MAX_PROPFIND_BYTES)
        {
            return Err(Error::InvalidInput("WebDAV listing is too large".into()));
        }
        let mut body = String::new();
        (&mut resp)
            .take(MAX_PROPFIND_BYTES + 1)
            .read_to_string(&mut body)?;
        if body.len() as u64 > MAX_PROPFIND_BYTES {
            return Err(Error::InvalidInput("WebDAV listing is too large".into()));
        }
        Ok(parse_propfind(&body))
    }

    /// Download `href` to a new file at `dest` (never replacing an existing
    /// file). Files above [`MAX_DOWNLOAD_BYTES`] are refused.
    ///
    /// # Errors
    /// `InvalidInput` when `href` is invalid, points to another origin or
    /// announces a file above the limit, `Other` as [`WebdavService::upload`],
    /// `Io` when `dest` exists or cannot be written.
    pub fn download(&self, href: &str, dest: impl AsRef<Path>) -> Result<()> {
        let cfg = self.require()?;
        let url = href_to_url(&cfg.base_url, href)?;
        let client = http_client()?;
        let mut resp = client
            .get(&url)
            .timeout(TRANSFER_TIMEOUT)
            .basic_auth(&cfg.username, Some(&cfg.password))
            .send()
            .map_err(|e| Error::Other(format!("webdav get: {e}")))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(Error::Other(format!("webdav get: HTTP {status}")));
        }
        check_content_length(resp.content_length(), MAX_DOWNLOAD_BYTES)?;
        write_stream_new(&mut resp, dest.as_ref(), MAX_DOWNLOAD_BYTES)
    }

    /// Delete the remote file at `href`.
    ///
    /// # Errors
    /// `InvalidInput` when `href` is invalid or points to another origin,
    /// otherwise `Other` as [`WebdavService::upload`].
    pub fn delete(&self, href: &str) -> Result<()> {
        let cfg = self.require()?;
        let url = href_to_url(&cfg.base_url, href)?;
        let client = http_client()?;
        let resp = client
            .delete(&url)
            .basic_auth(&cfg.username, Some(&cfg.password))
            .send()
            .map_err(|e| Error::Other(format!("webdav delete: {e}")))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(Error::Other(format!("webdav delete: HTTP {status}")));
        }
        Ok(())
    }

    fn config_path() -> PathBuf {
        crate::config::config_dir().join("webdav.json")
    }

    fn load_config() -> Option<WebdavConfig> {
        let path = Self::config_path();
        let _ = crate::config::ensure_private_file(&path);
        let text = fs::read_to_string(&path).ok()?;
        let mut cfg: WebdavConfig = serde_json::from_str(&text).ok()?;
        if cfg.password.is_empty() {
            cfg.password = crate::keyring::load_named_secret(PASSWORD_SECRET_KIND)
                .map_err(|e| {
                    log::warn!("webdav password unavailable from keyring: {e}");
                    e
                })
                .ok()
                .flatten()?;
        } else if crate::keyring::store_named_secret(
            PASSWORD_SECRET_KIND,
            PASSWORD_SECRET_LABEL,
            &cfg.password,
        )
        .is_ok()
        {
            let mut disk_cfg = cfg.clone();
            disk_cfg.password.clear();
            let _ = Self::write_config_file(&disk_cfg);
        }
        Some(cfg)
    }

    fn save_config(cfg: &WebdavConfig) -> Result<()> {
        let mut disk_cfg = cfg.clone();
        match crate::keyring::store_named_secret(
            PASSWORD_SECRET_KIND,
            PASSWORD_SECRET_LABEL,
            &cfg.password,
        ) {
            Ok(()) => disk_cfg.password.clear(),
            Err(e) => {
                log::warn!("webdav keyring save failed; keeping chmod 0600 fallback: {e}");
            }
        }
        Self::write_config_file(&disk_cfg)
    }

    fn write_config_file(cfg: &WebdavConfig) -> Result<()> {
        let path = Self::config_path();
        let text = serde_json::to_string_pretty(cfg)?;
        crate::config::atomic_write_private(&path, text.as_bytes())?;
        Ok(())
    }
}

impl Default for WebdavService {
    fn default() -> Self {
        Self::new()
    }
}

/// Uploads and downloads of a whole vault can take longer than the 60 s
/// allowed for listing and folder requests on a slow link.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(30 * 60);

impl std::fmt::Debug for WebdavConfig {
    // Never print the password, even in a debug log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebdavConfig")
            .field("base_url", &self.base_url)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("folder", &self.folder)
            .finish()
    }
}

/// Follow redirects, but never from https to plain http: the request carries
/// the account password (Basic auth), which must not go out unencrypted.
pub(crate) fn redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        let leaves_https = attempt.url().scheme() != "https"
            && attempt.previous().iter().any(|url| url.scheme() == "https");
        if attempt.previous().len() >= 10 {
            attempt.error("too many redirects")
        } else if leaves_https {
            attempt.stop()
        } else {
            attempt.follow()
        }
    })
}

fn http_client() -> Result<&'static Client> {
    static CLIENT: OnceLock<Client> = OnceLock::new();
    if let Some(client) = CLIENT.get() {
        return Ok(client);
    }
    let client = Client::builder()
        .timeout(Duration::from_secs(60))
        // A dead route fails in seconds, not after the system's minutes.
        .connect_timeout(Duration::from_secs(15))
        .redirect(redirect_policy())
        .build()
        .map_err(|e| Error::Other(format!("webdav http: {e}")))?;
    let _ = CLIENT.set(client);
    Ok(CLIENT.get().expect("client was initialized"))
}

fn propfind() -> Method {
    Method::from_bytes(b"PROPFIND").expect("PROPFIND is a valid method name")
}

const PROPFIND_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:">
  <d:prop>
    <d:displayname/>
    <d:getcontentlength/>
    <d:getlastmodified/>
    <d:resourcetype/>
  </d:prop>
</d:propfind>"#;

fn validate_server_url(value: &str) -> Result<url::Url> {
    let parsed = url::Url::parse(value)
        .map_err(|error| Error::InvalidInput(format!("invalid WebDAV URL: {error}")))?;
    let loopback = parsed
        .host_str()
        .is_some_and(|host| matches!(host, "localhost" | "127.0.0.1" | "::1"));
    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && loopback) {
        return Err(Error::InvalidInput(
            "WebDAV requires HTTPS except for a loopback test server".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.fragment().is_some() {
        return Err(Error::InvalidInput(
            "WebDAV URL must not contain credentials or a fragment".into(),
        ));
    }
    Ok(parsed)
}

/// Percent-encode the parts of a path that aren't already safe. Splits on `/`
/// so embedded slashes are preserved as path separators.
fn url_escape_path(s: &str) -> String {
    s.split('/')
        .map(url_escape_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn url_escape_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~') {
            out.push(ch);
        } else {
            let mut buf = [0u8; 4];
            for b in ch.encode_utf8(&mut buf).as_bytes() {
                out.push_str(&format!("%{:02X}", b));
            }
        }
    }
    out
}

/// Build an absolute URL from a server-returned `<d:href>`. Hrefs may be
/// absolute paths (`/remote.php/dav/files/alice/foo`) or full URLs.
fn href_to_url(base: &str, href: &str) -> Result<String> {
    let base = validate_server_url(base)?;
    let resolved = base
        .join(href)
        .map_err(|error| Error::InvalidInput(format!("invalid WebDAV href: {error}")))?;
    if resolved.scheme() != base.scheme()
        || resolved.host_str() != base.host_str()
        || resolved.port_or_known_default() != base.port_or_known_default()
    {
        return Err(Error::InvalidInput(
            "WebDAV server returned a cross-origin href".into(),
        ));
    }
    Ok(resolved.to_string())
}

/// Collapse empty segments: " /a//b/ " becomes "a/b".
fn normalize_folder(folder: &str) -> String {
    folder
        .split('/')
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

/// Every ancestor of `folder` plus itself, shortest first: "a/b" gives
/// ["a", "a/b"].
fn folder_prefixes(folder: &str) -> Vec<String> {
    let normalized = normalize_folder(folder);
    let mut out = Vec::new();
    let mut current = String::new();
    for segment in normalized.split('/').filter(|s| !s.is_empty()) {
        if !current.is_empty() {
            current.push('/');
        }
        current.push_str(segment);
        out.push(current.clone());
    }
    out
}

/// Minimal PROPFIND XML parser. We pull `<d:href>`, `<d:displayname>`,
/// `<d:getcontentlength>`, `<d:getlastmodified>`, and skip any entry whose
/// `<d:resourcetype>` contains `<d:collection/>`.
fn parse_propfind(xml: &str) -> Vec<WebdavFile> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = find_tag(rest, "response") {
        let after_open = &rest[start..];
        let Some(end) = find_close_tag(after_open, "response") else {
            break;
        };
        let block = &after_open[..end];
        rest = &after_open[end..];

        let is_collection = block.contains("<d:collection")
            || block.contains("<D:collection")
            || block.contains(":collection/>");
        if is_collection {
            // Could still be the folder itself rather than a sub-collection.
            // We always skip collections in the listing.
            continue;
        }

        let href = extract_inner(block, "href").unwrap_or_default();
        let display = extract_inner(block, "displayname").unwrap_or_default();
        let size = extract_inner(block, "getcontentlength")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let modified = extract_inner(block, "getlastmodified").unwrap_or_default();

        let name = if !display.is_empty() {
            display
        } else {
            href.rsplit('/')
                .find(|s| !s.is_empty())
                .unwrap_or("")
                .to_string()
        };
        if name.is_empty() {
            continue;
        }
        out.push(WebdavFile {
            name,
            href: href.trim().to_string(),
            modified: modified.trim().to_string(),
            size,
        });
    }
    out
}

fn find_tag(haystack: &str, local: &str) -> Option<usize> {
    // Match either `<d:tag` or `<D:tag` or `<tag` (no namespace).
    for needle in [
        format!("<d:{local}"),
        format!("<D:{local}"),
        format!("<{local}"),
    ] {
        if let Some(i) = haystack.find(&needle) {
            return Some(i);
        }
    }
    None
}

fn find_close_tag(haystack: &str, local: &str) -> Option<usize> {
    for needle in [
        format!("</d:{local}>"),
        format!("</D:{local}>"),
        format!("</{local}>"),
    ] {
        if let Some(i) = haystack.find(&needle) {
            return Some(i + needle.len());
        }
    }
    None
}

/// Return the text content of the first occurrence of `<{ns}:tag>...</{ns}:tag>`
/// inside `block`. Whitespace inside is preserved; the caller can trim.
fn extract_inner(block: &str, local: &str) -> Option<String> {
    let start = find_tag(block, local)?;
    let after_open_tag = &block[start..];
    // Move past the `>` that closes the opening tag (could have attributes).
    let gt = after_open_tag.find('>')?;
    let body_start = start + gt + 1;
    let body = &block[body_start..];
    let end = find_close_tag(body, local)?;
    let inner = &body[..end];
    // Strip the closing tag itself.
    let close_start = inner.rfind("</")?;
    Some(inner[..close_start].to_string())
}

/// One more try when a request could not reach the server (no route,
/// connection refused or timed out): phones drop connections for a moment
/// when they wake, change networks or leave the app.
trait SendRetrying {
    fn send_retrying(self) -> reqwest::Result<reqwest::blocking::Response>;
}

impl SendRetrying for reqwest::blocking::RequestBuilder {
    fn send_retrying(self) -> reqwest::Result<reqwest::blocking::Response> {
        let again = self.try_clone();
        match self.send() {
            Err(e) if e.is_connect() || e.is_timeout() => match again {
                Some(again) => {
                    std::thread::sleep(Duration::from_secs(2));
                    again.send()
                }
                None => Err(e),
            },
            other => other,
        }
    }
}

/// Largest single file the encrypted folder sync reads into memory.
const MAX_SYNC_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// A WebDAV folder (Nextcloud Files or any RFC 4918 server) used as the
/// remote of the encrypted folder sync. Paths are relative to
/// `config.folder`, with `/` between segments.
pub struct WebdavFolder {
    config: WebdavConfig,
    /// Folders already known to exist, so each is created only once.
    created: std::sync::Mutex<std::collections::HashSet<String>>,
}

impl WebdavFolder {
    /// Create a folder client for `config`, with its URL normalized and the folder name defaulted.
    ///
    /// # Errors
    /// `InvalidInput` when the server URL is not valid, not HTTPS (a loopback
    /// host may use HTTP) or carries credentials or a fragment.
    pub fn new(mut config: WebdavConfig) -> Result<Self> {
        config.base_url = crate::server_url::normalize(&config.base_url);
        validate_server_url(&config.base_url)?;
        config.folder = normalize_folder(&config.folder);
        if config.folder.is_empty() {
            config.folder = "AshyPass Sync".into();
        }
        Ok(Self {
            config,
            created: Default::default(),
        })
    }

    /// Check the address and credentials (PROPFIND on the base URL).
    ///
    /// # Errors
    /// `Other` when the server cannot be reached, refuses the user name or
    /// password, or answers with an error status.
    pub fn probe(&self) -> Result<()> {
        let resp = self
            .request(propfind(), &self.config.base_url)?
            .header("Depth", "0")
            .header("Content-Type", "application/xml")
            .body(PROPFIND_BODY)
            .send_retrying()
            .map_err(|e| Error::Other(format!("webdav probe: {}", error_chain(&e))))?;
        match resp.status().as_u16() {
            401 | 403 => Err(Error::Other(
                "WebDAV refused the user name or password (HTTP 401)".into(),
            )),
            status if status >= 400 => Err(Error::Other(format!("webdav probe: HTTP {status}"))),
            _ => Ok(()),
        }
    }

    fn url_of(&self, path: &str) -> String {
        let full = normalize_folder(&format!("{}/{path}", self.config.folder));
        format!("{}/{}", self.config.base_url, url_escape_path(&full))
    }

    fn request(&self, method: Method, url: &str) -> Result<reqwest::blocking::RequestBuilder> {
        Ok(http_client()?
            .request(method, url)
            .basic_auth(&self.config.username, Some(&self.config.password)))
    }

    /// Create `dir` (relative to the sync folder) and its parents.
    fn ensure_dir(&self, dir: &str) -> Result<()> {
        let full = normalize_folder(&format!("{}/{dir}", self.config.folder));
        for prefix in folder_prefixes(&full) {
            if self.created.lock().expect("lock").contains(&prefix) {
                continue;
            }
            let url = format!("{}/{}/", self.config.base_url, url_escape_path(&prefix));
            let resp = self
                .request(Method::from_bytes(b"MKCOL").expect("valid method"), &url)?
                .send_retrying()
                .map_err(|e| Error::Other(format!("webdav mkcol: {}", error_chain(&e))))?;
            let status = resp.status().as_u16();
            // 201 created, 405 already exists.
            if status != 201 && status != 405 {
                return Err(Error::Other(format!(
                    "webdav mkcol {prefix}: HTTP {status}"
                )));
            }
            self.created.lock().expect("lock").insert(prefix);
        }
        Ok(())
    }
}

impl crate::sync::folder::Remote for WebdavFolder {
    fn list(&self, dir: &str) -> Result<Vec<String>> {
        let url = format!("{}/", self.url_of(dir).trim_end_matches('/'));
        let mut resp = self
            .request(propfind(), &url)?
            .header("Depth", "1")
            .header("Content-Type", "application/xml")
            .body(PROPFIND_BODY)
            .send_retrying()
            .map_err(|e| Error::Other(format!("webdav propfind: {}", error_chain(&e))))?;
        let status = resp.status().as_u16();
        if status == 404 {
            return Ok(Vec::new());
        }
        if !(200..300).contains(&status) {
            return Err(Error::Other(format!("webdav propfind: HTTP {status}")));
        }
        const MAX_PROPFIND_BYTES: u64 = 16 * 1024 * 1024;
        let mut body = String::new();
        (&mut resp)
            .take(MAX_PROPFIND_BYTES + 1)
            .read_to_string(&mut body)?;
        if body.len() as u64 > MAX_PROPFIND_BYTES {
            return Err(Error::InvalidInput("WebDAV listing is too large".into()));
        }
        let base = validate_server_url(&url)?;
        Ok(child_names(&base, &body))
    }

    fn get(&self, path: &str) -> Result<Option<Vec<u8>>> {
        let mut resp = self
            .request(Method::GET, &self.url_of(path))?
            .timeout(TRANSFER_TIMEOUT)
            .send_retrying()
            .map_err(|e| Error::Other(format!("webdav get: {}", error_chain(&e))))?;
        let status = resp.status().as_u16();
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(Error::Other(format!("webdav get: HTTP {status}")));
        }
        check_content_length(resp.content_length(), MAX_SYNC_FILE_BYTES)?;
        let mut data = Vec::new();
        (&mut resp)
            .take(MAX_SYNC_FILE_BYTES + 1)
            .read_to_end(&mut data)?;
        if data.len() as u64 > MAX_SYNC_FILE_BYTES {
            return Err(Error::InvalidInput("WebDAV file is too large".into()));
        }
        Ok(Some(data))
    }

    fn put(&self, path: &str, data: &[u8]) -> Result<()> {
        if let Some((dir, _)) = path.rsplit_once('/') {
            self.ensure_dir(dir)?;
        } else {
            self.ensure_dir("")?;
        }
        let resp = self
            .request(Method::PUT, &self.url_of(path))?
            .timeout(TRANSFER_TIMEOUT)
            .body(data.to_vec())
            .send_retrying()
            .map_err(|e| Error::Other(format!("webdav put: {}", error_chain(&e))))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(Error::Other(format!("webdav put: HTTP {status}")));
        }
        Ok(())
    }
}

/// Names of the direct children (files and folders) of the collection at
/// `base`, from a Depth 1 PROPFIND answer. The collection itself is skipped.
fn child_names(base: &url::Url, xml: &str) -> Vec<String> {
    let segments = |url: &url::Url| -> Vec<String> {
        url.path()
            .split('/')
            .filter(|s| !s.is_empty())
            .map(percent_decode)
            .collect()
    };
    let parent = segments(base);
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = find_tag(rest, "response") {
        let after_open = &rest[start..];
        let Some(end) = find_close_tag(after_open, "response") else {
            break;
        };
        let block = &after_open[..end];
        rest = &after_open[end..];
        let Some(href) = extract_inner(block, "href") else {
            continue;
        };
        let Ok(url) = base.join(href.trim()) else {
            continue;
        };
        let path = segments(&url);
        if path.len() == parent.len() + 1 && path.starts_with(&parent) {
            out.push(path[parent.len()].clone());
        }
    }
    out
}

fn percent_decode(segment: &str) -> String {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
            if let Some(byte) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_names_lists_files_and_folders_but_not_the_folder_itself() {
        let xml = r#"<d:multistatus xmlns:d="DAV:">
  <d:response><d:href>/dav/AshyPass%20Sync/changes/</d:href>
    <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response>
  <d:response><d:href>/dav/AshyPass%20Sync/changes/dev%20a/</d:href>
    <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response>
  <d:response><d:href>https://cloud.example.com/dav/AshyPass Sync/changes/b%C3%A9.bin</d:href></d:response>
</d:multistatus>"#;
        let base =
            url::Url::parse("https://cloud.example.com/dav/AshyPass%20Sync/changes/").unwrap();
        assert_eq!(child_names(&base, xml), ["dev a", "bé.bin"]);
    }

    #[test]
    fn propfind_parses_two_files() {
        let xml = r#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/remote.php/dav/files/alice/AshyPass%20Backups/</d:href>
    <d:propstat><d:prop>
      <d:displayname>AshyPass Backups</d:displayname>
      <d:resourcetype><d:collection/></d:resourcetype>
    </d:prop></d:propstat>
  </d:response>
  <d:response>
    <d:href>/remote.php/dav/files/alice/AshyPass%20Backups/a.ashy</d:href>
    <d:propstat><d:prop>
      <d:displayname>a.ashy</d:displayname>
      <d:getcontentlength>1024</d:getcontentlength>
      <d:getlastmodified>Mon, 01 Jan 2024 00:00:00 GMT</d:getlastmodified>
      <d:resourcetype/>
    </d:prop></d:propstat>
  </d:response>
  <d:response>
    <d:href>/remote.php/dav/files/alice/AshyPass%20Backups/b.ashy</d:href>
    <d:propstat><d:prop>
      <d:displayname>b.ashy</d:displayname>
      <d:getcontentlength>2048</d:getcontentlength>
      <d:getlastmodified>Tue, 02 Jan 2024 00:00:00 GMT</d:getlastmodified>
      <d:resourcetype/>
    </d:prop></d:propstat>
  </d:response>
</d:multistatus>"#;
        let files = parse_propfind(xml);
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].name, "a.ashy");
        assert_eq!(files[0].size, 1024);
        assert_eq!(files[1].name, "b.ashy");
    }

    #[test]
    fn a_typed_domain_becomes_a_valid_https_url() {
        let url = crate::server_url::normalize("cloud.example.com/remote.php/dav/files/ana/");
        assert_eq!(url, "https://cloud.example.com/remote.php/dav/files/ana");
        assert!(validate_server_url(&url).is_ok());
    }

    #[test]
    fn escape_path_segments_only() {
        assert_eq!(
            url_escape_path("AshyPass Backups/foo bar.ashy"),
            "AshyPass%20Backups/foo%20bar.ashy"
        );
    }

    #[test]
    fn href_to_url_relative() {
        assert_eq!(
            href_to_url(
                "https://cloud.example.com/remote.php/dav/files/alice",
                "/remote.php/dav/files/alice/AshyPass%20Backups/a.ashy"
            )
            .unwrap(),
            "https://cloud.example.com/remote.php/dav/files/alice/AshyPass%20Backups/a.ashy"
        );
    }

    #[test]
    fn rejects_insecure_and_cross_origin_urls() {
        assert!(validate_server_url("http://cloud.example.com/dav").is_err());
        assert!(validate_server_url("http://127.0.0.1:8080/dav").is_ok());
        assert!(href_to_url(
            "https://cloud.example.com/dav",
            "https://attacker.example/backup.db"
        )
        .is_err());
    }

    #[test]
    fn downloads_do_not_replace_existing_files() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("backup.db");
        let mut first = std::io::Cursor::new(b"first".to_vec());
        write_stream_new(&mut first, &destination, MAX_DOWNLOAD_BYTES).unwrap();
        let mut second = std::io::Cursor::new(b"second".to_vec());
        assert!(write_stream_new(&mut second, &destination, MAX_DOWNLOAD_BYTES).is_err());
        assert_eq!(fs::read(destination).unwrap(), b"first");
    }

    #[test]
    fn nested_folders_create_parents_first() {
        assert_eq!(
            folder_prefixes("Backups/Ashy Pass/2024"),
            vec!["Backups", "Backups/Ashy Pass", "Backups/Ashy Pass/2024"]
        );
        assert_eq!(folder_prefixes(" /a//b/ "), vec!["a", "a/b"]);
        assert!(folder_prefixes("").is_empty());
    }
}
