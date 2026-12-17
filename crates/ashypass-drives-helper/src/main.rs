//! Privileged helper for Ashy Pass drive operations.
//!
//! Lifecycle: launched once via `pkexec` (single polkit prompt), then reads
//! requests from stdin as newline-delimited JSON and writes responses to
//! stdout. Stays alive for the duration of one encryption session, so a
//! whole `format` pipeline (wipe + luksFormat + open + mkfs + close) runs
//! under a single authentication.
//!
//! ## Request/Response protocol (JSON Lines)
//!
//! Request lines look like:
//! ```json
//! {"op":"luks-format","device":"/dev/disk/by-id/usb-…","label":"vault","allow_discards":false,"passphrase_b64":"...","expected":{"serial":"…","size_bytes":…,"model":"…"}}
//! {"op":"wipe","device":"/dev/disk/by-id/usb-…","mode":"encrypted-zero","expected":{…}}
//! {"op":"mkfs","mapped":"/dev/mapper/ashypass_vault","fs":"ext4","label":"vault"}
//! {"op":"luks-close","mapper_name":"ashypass_vault"}
//! {"op":"luks-open","device":"/dev/disk/by-id/usb-…-part1","mapper_name":"ashypass_docs","passphrase_b64":"...","keep_open":true}
//! {"op":"luks-lock","mapper_name":"ashypass_docs"}
//! {"op":"enroll-fido2","device":"/dev/disk/by-id/usb-…","passphrase_b64":"...","pin_required":true,"user_presence_required":true}
//! {"op":"shutdown"}
//! ```
//!
//! Besides the format session, the GUI uses one-shot sessions for the
//! user's Unlock (`luks-open` with `keep_open`, the mapping outlives the
//! session), Lock (`luks-lock`) and FIDO2 enrolment, so those also go
//! through the device checks below and the branded polkit action.
//!
//! Each request produces one or more response lines:
//! ```json
//! {"progress":{"copied":1048576,"total":7516192768}}
//! {"ok":true}
//! {"error":"…"}
//! ```
//!
//! Passphrases are transmitted base64-encoded so newlines and shell-special
//! bytes in user input never collide with the line-based protocol.
//!
//! Destructive requests (`wipe`, `luks-format`, and the session `luks-open`
//! whose mapping `mkfs` then formats) carry the identity (serial, size,
//! model, …) of the drive the user confirmed. The helper re-runs the safety
//! inspection on every such request, and again before `mkfs`, and refuses if
//! the device behind the path is no longer that drive.

use ashypass_drives::{
    detect::{find_volume_owner, list_all},
    fs::{mkfs, Filesystem},
    luks::{enroll_fido2, luks_close, luks_close_settled, luks_format, luks_open, FormatOptions},
    passphrase::{Passphrase, SecretString},
    runner::PlainRunner,
    safety::{
        check_lock_target, check_luks_volume, inspect, is_stable_link, resolve_by_id,
        DeviceIdentity, SafetyPolicy,
    },
    validate,
    wipe::{is_wipe_mapper, wipe_with_progress, WipeMode},
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

const MAX_REQUEST_BYTES: usize = 1024 * 1024;

#[derive(Default)]
struct SessionState {
    /// Mappings opened by this session (the format pipeline), keyed by
    /// mapper name. Only these may be formatted or closed with `luks-close`.
    opened_mappers: HashMap<String, SessionMapping>,
}

/// What a session mapping was opened on, so `mkfs` can re-check that the
/// mapping still sits on the drive the user confirmed.
struct SessionMapping {
    /// Stable `/dev/disk/by-id` path of the LUKS volume.
    device: PathBuf,
    expected: DeviceIdentity,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
enum Request {
    LuksFormat {
        device: PathBuf,
        label: String,
        #[serde(default)]
        allow_discards: bool,
        /// Base64-encoded passphrase (binary-safe over the JSON line protocol).
        /// Redacted in `Debug`, wiped on drop.
        passphrase_b64: SecretString,
        /// Identity of the drive the user confirmed.
        expected: DeviceIdentity,
    },
    LuksOpen {
        device: PathBuf,
        mapper_name: String,
        passphrase_b64: SecretString,
        #[serde(default)]
        allow_discards: bool,
        #[serde(default)]
        expected: Option<DeviceIdentity>,
        /// User unlock: the mapping is not tied to this session (it stays
        /// open when the helper exits and `mkfs` is refused on it).
        #[serde(default)]
        keep_open: bool,
    },
    LuksClose {
        mapper_name: String,
    },
    /// Close an `ashypass_*` mapping opened outside this session (the
    /// user's Lock action). The mapping must be unmounted already.
    LuksLock {
        mapper_name: String,
    },
    EnrollFido2 {
        device: PathBuf,
        passphrase_b64: SecretString,
        #[serde(default = "default_true")]
        pin_required: bool,
        #[serde(default = "default_true")]
        user_presence_required: bool,
    },
    Wipe {
        device: PathBuf,
        mode: WipeModeReq,
        expected: DeviceIdentity,
    },
    Mkfs {
        mapped: PathBuf,
        fs: FsReq,
        label: String,
    },
    Shutdown,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum WipeModeReq {
    EncryptedZero,
    SecureDiscard,
    Random,
    None,
}
impl From<WipeModeReq> for WipeMode {
    fn from(m: WipeModeReq) -> Self {
        match m {
            WipeModeReq::EncryptedZero => WipeMode::EncryptedZero,
            WipeModeReq::SecureDiscard => WipeMode::SecureDiscard,
            WipeModeReq::Random => WipeMode::Random,
            WipeModeReq::None => WipeMode::None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum FsReq {
    Ext4,
    Btrfs,
    Xfs,
}
impl From<FsReq> for Filesystem {
    fn from(f: FsReq) -> Self {
        match f {
            FsReq::Ext4 => Filesystem::Ext4,
            FsReq::Btrfs => Filesystem::Btrfs,
            FsReq::Xfs => Filesystem::Xfs,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Response {
    Ok { ok: bool },
    Error { error: String },
    Progress { progress: ProgressPayload },
}

#[derive(Debug, Serialize)]
struct ProgressPayload {
    copied: u64,
    total: u64,
}

fn main() {
    // We're invoked as root via pkexec. Bail loudly if not — running as a
    // regular user would silently fail at the first `cryptsetup`.
    // SAFETY: geteuid takes no arguments, touches no memory and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("ashypass-drives-helper: must run as root (via pkexec)");
        std::process::exit(2);
    }

    std::env::set_var("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    let runner = PlainRunner;
    let mut state = SessionState::default();
    let mut input = stdin.lock();

    loop {
        let mut line = match read_request_line(&mut input) {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(e) => {
                write_response(
                    &mut stdout,
                    Response::Error {
                        error: format!("stdin: {e}"),
                    },
                );
                continue;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let parsed = serde_json::from_str::<Request>(&line);
        // The raw line may carry a base64 passphrase.
        line.zeroize();
        let req: Request = match parsed {
            Ok(r) => r,
            Err(e) => {
                write_response(
                    &mut stdout,
                    Response::Error {
                        error: format!("parse: {e}"),
                    },
                );
                continue;
            }
        };

        let ControlFlow::Continue(res) = handle(&runner, &mut state, req, &mut stdout) else {
            break;
        };
        write_response(&mut stdout, res);
    }
    close_session_mappers(&runner, &mut state);
}

/// Run one request. `Break` means stop reading: the caller then closes the
/// session's mappings and exits.
fn handle(
    runner: &PlainRunner,
    state: &mut SessionState,
    req: Request,
    stdout: &mut std::io::StdoutLock<'_>,
) -> ControlFlow<(), Response> {
    let response = match req {
        Request::Shutdown => return ControlFlow::Break(()),
        Request::LuksFormat {
            device,
            label,
            allow_discards,
            passphrase_b64,
            expected,
        } => {
            let device = match validate_destructive_device(&device, &expected) {
                Ok(device) => device,
                Err(error) => return ControlFlow::Continue(Response::Error { error }),
            };
            if let Err(error) = validate_label(&label) {
                return ControlFlow::Continue(Response::Error { error });
            }
            let pp = match decode_pp(&passphrase_b64) {
                Ok(p) => p,
                Err(e) => return ControlFlow::Continue(Response::Error { error: e }),
            };
            if pp.is_empty() {
                return ControlFlow::Continue(Response::Error {
                    error: "refusing empty passphrase".into(),
                });
            }
            let opts = FormatOptions {
                label,
                subsystem: Some("ashypass".into()),
                allow_discards,
            };
            match luks_format(runner, &device, &pp, &opts) {
                Ok(()) => Response::Ok { ok: true },
                Err(e) => Response::Error {
                    error: e.to_string(),
                },
            }
        }
        Request::LuksOpen {
            device,
            mapper_name,
            passphrase_b64,
            allow_discards,
            expected,
            keep_open,
        } => {
            if let Err(error) = validate_open_mapper_name(&mapper_name) {
                return ControlFlow::Continue(Response::Error { error });
            }
            if state.opened_mappers.contains_key(&mapper_name) {
                return ControlFlow::Continue(Response::Error {
                    error: "mapper is already open in this session".into(),
                });
            }
            let validated = if keep_open {
                if expected.is_some() {
                    return ControlFlow::Continue(Response::Error {
                        error: "keep_open cannot be combined with expected".into(),
                    });
                }
                validate_unlock_device(&device, true).map(|device| (device, None))
            } else {
                // A session mapping is what `mkfs` formats: it must be bound
                // to the drive the user confirmed, like the other
                // destructive steps.
                let Some(expected) = expected else {
                    return ControlFlow::Continue(Response::Error {
                        error: "a session luks-open requires the confirmed device identity".into(),
                    });
                };
                validate_luks_device(&device, &expected).map(|device| (device, Some(expected)))
            };
            let (device, expected) = match validated {
                Ok(validated) => validated,
                Err(error) => return ControlFlow::Continue(Response::Error { error }),
            };
            let pp = match decode_pp(&passphrase_b64) {
                Ok(p) => p,
                Err(e) => return ControlFlow::Continue(Response::Error { error: e }),
            };
            match luks_open(runner, &device, &mapper_name, &pp, allow_discards) {
                Ok(_) => {
                    if let Some(expected) = expected {
                        state
                            .opened_mappers
                            .insert(mapper_name, SessionMapping { device, expected });
                    }
                    Response::Ok { ok: true }
                }
                Err(e) => Response::Error {
                    error: e.to_string(),
                },
            }
        }
        Request::LuksClose { mapper_name } => {
            if !state.opened_mappers.contains_key(&mapper_name) {
                return ControlFlow::Continue(Response::Error {
                    error: "refusing to close a mapper not opened by this session".into(),
                });
            }
            // Runs right after mkfs: wait for udev and retry while busy.
            match luks_close_settled(runner, &mapper_name) {
                Ok(()) => {
                    state.opened_mappers.remove(&mapper_name);
                    Response::Ok { ok: true }
                }
                Err(e) => Response::Error {
                    error: e.to_string(),
                },
            }
        }
        Request::LuksLock { mapper_name } => {
            if state.opened_mappers.contains_key(&mapper_name) {
                return ControlFlow::Continue(Response::Error {
                    error: "mapper belongs to this session; use luks-close".into(),
                });
            }
            if let Err(error) = list_all()
                .map_err(|error| error.to_string())
                .and_then(|drives| {
                    check_lock_target(&drives, &mapper_name)
                        .map(|_| ())
                        .map_err(|error| error.to_string())
                })
            {
                return ControlFlow::Continue(Response::Error { error });
            }
            match luks_close_settled(runner, &mapper_name) {
                Ok(()) => Response::Ok { ok: true },
                Err(e) => Response::Error {
                    error: e.to_string(),
                },
            }
        }
        Request::EnrollFido2 {
            device,
            passphrase_b64,
            pin_required,
            user_presence_required,
        } => {
            let device = match validate_unlock_device(&device, false) {
                Ok(device) => device,
                Err(error) => return ControlFlow::Continue(Response::Error { error }),
            };
            let pp = match decode_pp(&passphrase_b64) {
                Ok(p) => p,
                Err(e) => return ControlFlow::Continue(Response::Error { error: e }),
            };
            match enroll_fido2(runner, &device, &pp, pin_required, user_presence_required) {
                Ok(()) => Response::Ok { ok: true },
                Err(e) => Response::Error {
                    error: e.to_string(),
                },
            }
        }
        Request::Wipe {
            device,
            mode,
            expected,
        } => {
            let device = match validate_destructive_device(&device, &expected) {
                Ok(device) => device,
                Err(error) => return ControlFlow::Continue(Response::Error { error }),
            };
            let r = wipe_with_progress(runner, &device, mode.into(), &mut |copied| {
                // Use 0 as total when unknown — the GUI will fall back to
                // its own diskstats poller anyway. The point of emitting
                // here is so a non-GUI client (e.g. another CLI) can pipe
                // progress without poking /proc.
                write_response(
                    stdout,
                    Response::Progress {
                        progress: ProgressPayload { copied, total: 0 },
                    },
                );
            });
            match r {
                Ok(()) => Response::Ok { ok: true },
                Err(e) => Response::Error {
                    error: e.to_string(),
                },
            }
        }
        Request::Mkfs { mapped, fs, label } => {
            let Some(mapper_name) = mapped.file_name().and_then(|name| name.to_str()) else {
                return ControlFlow::Continue(Response::Error {
                    error: "invalid mapper path".into(),
                });
            };
            let mapper_path = PathBuf::from("/dev/mapper").join(mapper_name);
            let session = state.opened_mappers.get(mapper_name);
            let Some(session) = session.filter(|_| mapped == mapper_path) else {
                return ControlFlow::Continue(Response::Error {
                    error: "refusing to format a mapper not opened by this session".into(),
                });
            };
            let fs: Filesystem = fs.into();
            if let Err(error) = validate::validate_label_for_fs(&label, fs) {
                return ControlFlow::Continue(Response::Error {
                    error: error.to_string(),
                });
            }
            if let Err(error) = verify_session_mapping(mapper_name, session) {
                return ControlFlow::Continue(Response::Error { error });
            }
            match mkfs(runner, &mapped, fs, &label) {
                Ok(()) => Response::Ok { ok: true },
                Err(e) => Response::Error {
                    error: e.to_string(),
                },
            }
        }
    };
    ControlFlow::Continue(response)
}

fn close_session_mappers(runner: &PlainRunner, state: &mut SessionState) {
    for mapper in std::mem::take(&mut state.opened_mappers).into_keys() {
        if let Err(error) = luks_close(runner, &mapper) {
            eprintln!("ashypass-drives-helper: could not close {mapper}: {error}");
        }
    }
}

/// Read one request line of at most [`MAX_REQUEST_BYTES`]. Lines may carry a
/// base64 passphrase, so every partial buffer is wiped on the error paths.
fn read_request_line(reader: &mut impl BufRead) -> std::io::Result<Option<String>> {
    let mut bytes = Vec::new();
    let read = {
        let mut limited = std::io::Read::take(&mut *reader, (MAX_REQUEST_BYTES + 1) as u64);
        limited.read_until(b'\n', &mut bytes)
    };
    let read = match read {
        Ok(read) => read,
        Err(error) => {
            bytes.zeroize();
            return Err(error);
        }
    };
    if read == 0 {
        return Ok(None);
    }
    if bytes.len() > MAX_REQUEST_BYTES {
        let complete = bytes.ends_with(b"\n");
        bytes.zeroize();
        if !complete {
            discard_line(reader)?;
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "request exceeds 1 MiB",
        ));
    }
    if bytes.ends_with(b"\n") {
        bytes.pop();
        if bytes.ends_with(b"\r") {
            bytes.pop();
        }
    }
    String::from_utf8(bytes).map(Some).map_err(|error| {
        error.into_bytes().zeroize();
        std::io::Error::new(std::io::ErrorKind::InvalidData, "request is not UTF-8")
    })
}

/// Skip the rest of the current line (through its `\n`, or to EOF) without
/// buffering it: only the reader's own buffer is ever touched.
fn discard_line(reader: &mut impl BufRead) -> std::io::Result<()> {
    loop {
        let (consumed, done) = {
            let buf = match reader.fill_buf() {
                Ok(buf) => buf,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if buf.is_empty() {
                return Ok(());
            }
            match buf.iter().position(|&b| b == b'\n') {
                Some(end) => (end + 1, true),
                None => (buf.len(), false),
            }
        };
        reader.consume(consumed);
        if done {
            return Ok(());
        }
    }
}

/// Re-inspect a whole-disk target right before a destructive step: it must
/// pass every safety guard **and** still be the drive the user confirmed.
fn validate_destructive_device(
    device: &Path,
    expected: &DeviceIdentity,
) -> std::result::Result<PathBuf, String> {
    let report = inspect(device, SafetyPolicy::default()).map_err(|error| error.to_string())?;
    report.assert_safe().map_err(|error| error.to_string())?;
    expected
        .verify(&report.identity())
        .map_err(|error| error.to_string())?;
    require_stable_device(report.canonical_path)
}

/// Validate the target of a session `luks-open`: a whole disk or partition
/// of a detected removable drive, addressed by its node or a `/dev/disk/`
/// link, that passes every safety guard and is still the drive the user
/// confirmed.
fn validate_luks_device(
    device: &Path,
    expected: &DeviceIdentity,
) -> std::result::Result<PathBuf, String> {
    let node = std::fs::canonicalize(device)
        .map_err(|_| format!("device not found: {}", device.display()))?;
    if node != device && !is_stable_link(device) {
        return Err("device must be a kernel node or a /dev/disk/by-id link".into());
    }
    let drives = list_all().map_err(|error| error.to_string())?;
    let parent = find_volume_owner(&drives, &node)
        .ok_or_else(|| "device is not a detected removable drive or partition".to_string())?;
    let report = inspect(Path::new(&parent.path), SafetyPolicy::default())
        .map_err(|error| error.to_string())?;
    report.assert_safe().map_err(|error| error.to_string())?;
    expected
        .verify(&report.identity())
        .map_err(|error| error.to_string())?;
    let stable = if device.starts_with("/dev/disk/by-id") {
        device.to_path_buf()
    } else {
        resolve_by_id(&node)
            .ok_or_else(|| "device has no stable /dev/disk/by-id path".to_string())?
    };
    require_stable_device(stable)
}

/// Validate the target of a user unlock or FIDO2 enrolment: a `crypto_LUKS`
/// volume (whole disk or partition) of a detected removable drive, addressed
/// by its node or a `/dev/disk/` link, and reachable through a stable
/// `/dev/disk/by-id` path. Unlike [`validate_luks_device`] other volumes of
/// the drive may be mounted: nothing is erased here.
fn validate_unlock_device(
    device: &Path,
    require_locked: bool,
) -> std::result::Result<PathBuf, String> {
    let node = std::fs::canonicalize(device)
        .map_err(|_| format!("device not found: {}", device.display()))?;
    if node != device && !is_stable_link(device) {
        return Err("device must be a kernel node or a /dev/disk/by-id link".into());
    }
    let drives = list_all().map_err(|error| error.to_string())?;
    check_luks_volume(&drives, &node, require_locked).map_err(|error| error.to_string())?;
    let stable = if device.starts_with("/dev/disk/by-id") {
        device.to_path_buf()
    } else {
        resolve_by_id(&node)
            .ok_or_else(|| "device has no stable /dev/disk/by-id path".to_string())?
    };
    require_stable_device(stable)
}

/// Re-check a session mapping right before `mkfs` writes through it: it must
/// still be open on the volume it was opened on, nothing on the drive may be
/// mounted or stacked, and the drive must still be the one the user
/// confirmed.
fn verify_session_mapping(
    mapper_name: &str,
    session: &SessionMapping,
) -> std::result::Result<(), String> {
    let node = std::fs::canonicalize(&session.device)
        .map_err(|_| format!("device not found: {}", session.device.display()))?;
    let drives = list_all().map_err(|error| error.to_string())?;
    let drive = find_volume_owner(&drives, &node)
        .ok_or_else(|| "device is not a detected removable drive or partition".to_string())?;
    let volume = drive
        .volumes()
        .find(|v| Path::new(&v.path) == node)
        .ok_or_else(|| format!("{} holds no volume", node.display()))?;
    if volume.active_mapping.as_deref() != Some(mapper_name) {
        return Err(format!(
            "/dev/mapper/{mapper_name} is no longer open on {}",
            session.device.display()
        ));
    }
    if drive.mountpoint.is_some()
        || drive
            .volumes()
            .any(|v| v.mountpoint.is_some() || v.inner_mountpoint.is_some())
    {
        return Err("a volume of the device is mounted".into());
    }
    if drive
        .volumes()
        .any(|v| v.active_mapping.is_some() && v.path != volume.path)
    {
        return Err("the device has another open encrypted mapping".into());
    }
    if let Some(stacked) = drive.stacked.first() {
        return Err(format!("device is in use by {stacked}"));
    }
    // The session's own mapping is expected here, so the mount and mapping
    // guards were applied above; the remaining guards (removable, writable,
    // not in crypttab) and the identity check run as for the other
    // destructive steps.
    let policy = SafetyPolicy {
        allow_mounted: true,
        ..SafetyPolicy::default()
    };
    let report = inspect(Path::new(&drive.path), policy).map_err(|error| error.to_string())?;
    report.assert_safe().map_err(|error| error.to_string())?;
    session
        .expected
        .verify(&report.identity())
        .map_err(|error| error.to_string())
}

fn require_stable_device(path: PathBuf) -> std::result::Result<PathBuf, String> {
    if !path.starts_with("/dev/disk/by-id") {
        return Err("device has no stable /dev/disk/by-id path".into());
    }
    Ok(path)
}

fn validate_mapper_name(name: &str) -> std::result::Result<(), String> {
    validate::validate_mapper_name(name).map_err(|error| error.to_string())
}

/// Mapper names a `luks-open` may create: valid, and outside the namespace
/// reserved for the wipe step (a leftover wipe mapping is closed and reused
/// by the wipe, and must never be handed out as an unlocked volume).
fn validate_open_mapper_name(name: &str) -> std::result::Result<(), String> {
    validate_mapper_name(name)?;
    if is_wipe_mapper(name) {
        return Err(format!("mapper name {name} is reserved for the wipe step"));
    }
    Ok(())
}

fn validate_label(label: &str) -> std::result::Result<(), String> {
    validate::validate_label(label).map_err(|error| error.to_string())
}

fn decode_pp(b64: &SecretString) -> std::result::Result<Passphrase, String> {
    use base64_decode_minimal as b64dec;
    let bytes = b64dec::decode(b64.expose()).map_err(|e| format!("passphrase base64: {e}"))?;
    Ok(Passphrase::new(bytes))
}

fn write_response(out: &mut std::io::StdoutLock<'_>, r: Response) {
    let line = serde_json::to_string(&r)
        .unwrap_or_else(|e| format!(r#"{{"error":"serialise failed: {e}"}}"#));
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_mapper_names() {
        assert!(validate_mapper_name("ashypass_vault-1").is_ok());
        assert!(validate_mapper_name("system-root").is_err());
        assert!(validate_mapper_name("ashypass_../../root").is_err());
    }

    #[test]
    fn luks_open_refuses_the_wipe_mapper_namespace() {
        assert!(validate_open_mapper_name("ashypass_vault").is_ok());
        assert!(validate_open_mapper_name("ashypass_wipe_tmpfoo").is_ok());
        for name in ["ashypass_wipe_tmp", "ashypass_wipe_tmp_sdb"] {
            let error = validate_open_mapper_name(name).unwrap_err();
            assert!(error.contains("reserved"), "{error}");
        }
        assert!(validate_open_mapper_name("system-root").is_err());
    }

    fn handle_line(state: &mut SessionState, line: &str) -> Response {
        let req: Request = serde_json::from_str(line).unwrap();
        let stdout = std::io::stdout();
        match handle(&PlainRunner, state, req, &mut stdout.lock()) {
            ControlFlow::Continue(response) => response,
            ControlFlow::Break(()) => panic!("{line} stops the helper"),
        }
    }

    fn error_of(response: Response) -> String {
        match response {
            Response::Error { error } => error,
            other => panic!("expected an error, got {other:?}"),
        }
    }

    #[test]
    fn session_luks_open_requires_the_confirmed_identity() {
        // Refused before any device access or passphrase decoding.
        let mut state = SessionState::default();
        let line = r#"{"op":"luks-open","device":"/dev/disk/by-id/usb-X-0:0","mapper_name":"ashypass_v","passphrase_b64":"cHc="}"#;
        let error = error_of(handle_line(&mut state, line));
        assert!(error.contains("identity"), "{error}");
        // Reserved names are refused in both modes.
        for keep_open in ["false", "true"] {
            let line = format!(
                r#"{{"op":"luks-open","device":"/dev/sdb","mapper_name":"ashypass_wipe_tmp","passphrase_b64":"cHc=","keep_open":{keep_open}}}"#
            );
            let error = error_of(handle_line(&mut state, &line));
            assert!(error.contains("reserved"), "{error}");
        }
        assert!(state.opened_mappers.is_empty());
    }

    #[test]
    fn mkfs_only_targets_session_mappings() {
        let mut state = SessionState::default();
        let line = r#"{"op":"mkfs","mapped":"/dev/mapper/ashypass_v","fs":"ext4","label":"v"}"#;
        let error = error_of(handle_line(&mut state, line));
        assert!(error.contains("not opened by this session"), "{error}");
        // A path that merely ends in a session mapper name is refused too.
        state.opened_mappers.insert(
            "ashypass_v".into(),
            SessionMapping {
                device: PathBuf::from("/dev/disk/by-id/usb-ashypass-test-missing-0:0"),
                expected: DeviceIdentity {
                    serial: Some("X".into()),
                    size_bytes: 1,
                    model: None,
                    by_id: None,
                    wwn: None,
                    ptuuid: None,
                    diskseq: None,
                },
            },
        );
        let line = r#"{"op":"mkfs","mapped":"/tmp/ashypass_v","fs":"ext4","label":"v"}"#;
        let error = error_of(handle_line(&mut state, line));
        assert!(error.contains("not opened by this session"), "{error}");
        // The backing device is re-checked before anything is written.
        let line = r#"{"op":"mkfs","mapped":"/dev/mapper/ashypass_v","fs":"ext4","label":"v"}"#;
        let error = error_of(handle_line(&mut state, line));
        assert!(error.contains("device not found"), "{error}");
    }

    #[test]
    fn validates_labels() {
        assert!(validate_label("vault").is_ok());
        assert!(validate_label("").is_err());
        assert!(validate_label("a\nb").is_err());
        assert!(validate_label(&"a".repeat(48)).is_err());
    }

    #[test]
    fn destructive_requests_require_the_confirmed_identity() {
        // No `expected`: refused at parse time, before any device access.
        let missing = r#"{"op":"wipe","device":"/dev/sdb","mode":"none"}"#;
        assert!(serde_json::from_str::<Request>(missing).is_err());
        let missing =
            r#"{"op":"luks-format","device":"/dev/sdb","label":"v","passphrase_b64":"cHc="}"#;
        assert!(serde_json::from_str::<Request>(missing).is_err());

        let ok = r#"{"op":"wipe","device":"/dev/disk/by-id/usb-X-0:0","mode":"encrypted-zero","expected":{"serial":"E0D55EA5","size_bytes":42,"model":null}}"#;
        match serde_json::from_str::<Request>(ok).unwrap() {
            Request::Wipe { expected, .. } => {
                assert_eq!(expected.serial.as_deref(), Some("E0D55EA5"));
                assert_eq!(expected.size_bytes, 42);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn unlock_lock_and_enrol_requests_parse() {
        // Old clients never send `keep_open`: a session-bound open.
        let line = r#"{"op":"luks-open","device":"/dev/sdb","mapper_name":"ashypass_v","passphrase_b64":"cHc="}"#;
        match serde_json::from_str::<Request>(line).unwrap() {
            Request::LuksOpen { keep_open, .. } => assert!(!keep_open),
            other => panic!("unexpected {other:?}"),
        }
        let line = r#"{"op":"luks-open","device":"/dev/sdb","mapper_name":"ashypass_v","passphrase_b64":"cHc=","keep_open":true}"#;
        match serde_json::from_str::<Request>(line).unwrap() {
            Request::LuksOpen { keep_open, .. } => assert!(keep_open),
            other => panic!("unexpected {other:?}"),
        }
        let line = r#"{"op":"luks-lock","mapper_name":"ashypass_v"}"#;
        assert!(matches!(
            serde_json::from_str::<Request>(line).unwrap(),
            Request::LuksLock { .. }
        ));
        let line = r#"{"op":"enroll-fido2","device":"/dev/sdb","passphrase_b64":"cHc="}"#;
        match serde_json::from_str::<Request>(line).unwrap() {
            Request::EnrollFido2 {
                pin_required,
                user_presence_required,
                ..
            } => assert!(pin_required && user_presence_required),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn unlock_targets_are_validated_before_anything_runs() {
        assert!(validate_unlock_device(Path::new("/dev/does-not-exist-ashypass"), true).is_err());
        // A symlink outside /dev/disk is refused even if it resolves.
        let link =
            std::env::temp_dir().join(format!("ashypass-helper-test-{}", std::process::id()));
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink("/dev/null", &link).unwrap();
        let result = validate_unlock_device(&link, true);
        let _ = std::fs::remove_file(&link);
        let error = result.unwrap_err();
        assert!(error.contains("kernel node"), "{error}");
    }

    #[test]
    fn request_debug_never_shows_the_passphrase() {
        let line = r#"{"op":"luks-open","device":"/dev/sdb","mapper_name":"ashypass_v","passphrase_b64":"c2VjcmV0LXBhc3M="}"#;
        let req: Request = serde_json::from_str(line).unwrap();
        let debug = format!("{req:?}");
        assert!(!debug.contains("c2VjcmV0LXBhc3M"), "{debug}");
    }

    #[test]
    fn base64_decoder_roundtrip() {
        assert_eq!(
            base64_decode_minimal::decode("Zm9vYmFy").unwrap(),
            b"foobar"
        );
        assert_eq!(base64_decode_minimal::decode("Zg==").unwrap(), b"f");
        assert!(base64_decode_minimal::decode("Zm9v*").is_err());
    }

    #[test]
    fn bounds_protocol_lines() {
        let mut valid = std::io::Cursor::new(b"{\"op\":\"shutdown\"}\n".to_vec());
        assert_eq!(
            read_request_line(&mut valid).unwrap().as_deref(),
            Some("{\"op\":\"shutdown\"}")
        );

        let mut oversized = std::io::Cursor::new(vec![b'x'; MAX_REQUEST_BYTES + 2]);
        assert!(read_request_line(&mut oversized).is_err());
    }

    #[test]
    fn oversized_lines_are_skipped_in_bounded_chunks() {
        // Several MiB with no newline, then a valid request: the reader
        // resynchronises on the next line.
        let mut input = vec![b'x'; 3 * MAX_REQUEST_BYTES + 17];
        input.extend_from_slice(b"\n{\"op\":\"shutdown\"}\n");
        let mut reader = std::io::BufReader::with_capacity(64, std::io::Cursor::new(input));
        assert!(read_request_line(&mut reader).is_err());
        assert_eq!(
            read_request_line(&mut reader).unwrap().as_deref(),
            Some("{\"op\":\"shutdown\"}")
        );
        assert_eq!(read_request_line(&mut reader).unwrap(), None);

        // Over the limit up to EOF.
        let mut reader = std::io::Cursor::new(vec![b'x'; MAX_REQUEST_BYTES + 5]);
        assert!(read_request_line(&mut reader).is_err());
        assert_eq!(read_request_line(&mut reader).unwrap(), None);

        // Not UTF-8: refused, and the stream stays in sync.
        let mut reader = std::io::Cursor::new(b"\xff\xfe\n{\"op\":\"shutdown\"}\n".to_vec());
        assert!(read_request_line(&mut reader).is_err());
        assert!(read_request_line(&mut reader).unwrap().is_some());
    }

    #[test]
    fn discard_line_stops_after_the_newline() {
        let mut reader =
            std::io::BufReader::with_capacity(4, std::io::Cursor::new(b"abcdefg\nnext".to_vec()));
        discard_line(&mut reader).unwrap();
        let mut rest = String::new();
        std::io::Read::read_to_string(&mut reader, &mut rest).unwrap();
        assert_eq!(rest, "next");
    }
}

// Minimal, zero-dep base64 decoder so the helper has no extra crates.
// Standard base64 (RFC 4648); allows trailing `=` padding, ignores
// whitespace. Returns `Result<Vec<u8>, &'static str>`.
mod base64_decode_minimal {
    pub fn decode(input: &str) -> Result<Vec<u8>, &'static str> {
        let mut buf = Vec::with_capacity(input.len() / 4 * 3);
        let mut bits: u32 = 0;
        let mut nbits: u32 = 0;
        for &b in input.as_bytes() {
            if b == b'=' || b.is_ascii_whitespace() {
                continue;
            }
            let v: u32 = match b {
                b'A'..=b'Z' => u32::from(b - b'A'),
                b'a'..=b'z' => u32::from(b - b'a' + 26),
                b'0'..=b'9' => u32::from(b - b'0' + 52),
                b'+' => 62,
                b'/' => 63,
                _ => return Err("invalid base64 byte"),
            };
            bits = (bits << 6) | v;
            nbits += 6;
            if nbits >= 8 {
                nbits -= 8;
                buf.push((bits >> nbits) as u8);
            }
        }
        Ok(buf)
    }
}
