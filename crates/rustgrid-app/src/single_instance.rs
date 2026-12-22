//! A single-instance guard, so double-clicking `RustGrid.exe` again just focuses the running app
//! instead of opening a second copy.
//!
//! On Windows this is a named kernel mutex (the OS releases it automatically when the process
//! exits). Elsewhere it is an advisory `flock` on a file under a per-user private directory, which
//! is likewise released by the OS on exit — so a crash never leaves a stale lock. The returned
//! guard must be kept alive for as long as the app runs.
//!
//! A later launch may carry file arguments (a SQLite database dragged onto the executable). It
//! cannot show them itself, so [`forward_to_running`] leaves the paths in a small file that the
//! running instance polls through [`take_forwarded_paths`].
//!
//! Both files live in `temp_dir()/rustgrid-<uid>` (Unix), created with mode 0700 and rejected if it
//! is not owned by this user. A predictable path directly in the shared `/tmp` would let another
//! local user pre-create a symlink and have RustGrid write through it (CWE-377/59), or squat the
//! lock and keep the app from starting.

use std::path::PathBuf;

/// The single-instance lock. Keep the value alive in `main`; dropping it releases the lock.
pub struct Guard {
    _inner: imp::Inner,
}

/// Try to become the single running instance. Returns `None` when another instance already holds
/// the lock, in which case the caller should exit immediately.
pub fn acquire() -> Option<Guard> {
    imp::acquire().map(|_inner| Guard { _inner })
}

/// The per-user directory the lock and the pending-paths file live in. `None` when it cannot be
/// created securely, in which case the caller fails open (a working app beats a locked-out one).
#[cfg(unix)]
fn private_runtime_dir() -> Option<PathBuf> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let uid = unsafe { libc::getuid() };
    let dir = std::env::temp_dir().join(format!("rustgrid-{uid}"));
    match std::fs::symlink_metadata(&dir) {
        Ok(metadata) => {
            // A directory pre-created by another user (or a symlink to one) must not be used.
            if !metadata.is_dir() || metadata.uid() != uid {
                return None;
            }
            // Tighten it in case an earlier version or a different umask left it group/world
            // accessible.
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        Err(_) => {
            std::fs::create_dir_all(&dir).ok()?;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    Some(dir)
}

#[cfg(not(unix))]
fn private_runtime_dir() -> Option<PathBuf> {
    // Windows' `temp_dir()` is `%TEMP%`, which is already per-user.
    Some(std::env::temp_dir())
}

/// The file a second instance uses to hand paths to the running one.
fn pending_paths_file() -> Option<PathBuf> {
    private_runtime_dir().map(|dir| dir.join("pending-open"))
}

/// Hand `paths` to the running instance. A no-op when there is nothing to open.
pub fn forward_to_running(paths: &[PathBuf]) {
    if paths.is_empty() {
        return;
    }
    let Some(target) = pending_paths_file() else {
        return;
    };
    let body = paths
        .iter()
        .map(|path| path.to_string_lossy())
        .collect::<Vec<_>>()
        .join("\n");
    let temporary = target.with_extension(format!("tmp-{}", std::process::id()));
    if write_private(&temporary, body.as_bytes()).is_err() {
        return;
    }
    // `rename` replaces an existing file atomically on Unix; Windows refuses to overwrite, so the
    // old request is cleared first. A running instance that reads in that instant simply sees no
    // request and picks this one up on its next poll.
    let _ = std::fs::remove_file(&target);
    let _ = std::fs::rename(&temporary, &target);
}

/// Paths another launch asked this instance to open. Reading consumes the request.
pub fn take_forwarded_paths() -> Vec<PathBuf> {
    let Some(target) = pending_paths_file() else {
        return Vec::new();
    };
    let Ok(body) = read_private(&target) else {
        return Vec::new();
    };
    let _ = std::fs::remove_file(&target);
    String::from_utf8_lossy(&body)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(PathBuf::from)
        .collect()
}

/// Write `bytes` to `path`, refusing to follow a symlink on Unix.
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)
}

/// Read `path`, refusing to follow a symlink on Unix.
fn read_private(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(target_os = "windows")]
mod imp {
    use std::time::Duration;

    use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
    use windows::Win32::System::Threading::CreateMutexW;
    use windows::core::w;

    pub(super) struct Inner;

    pub(super) fn acquire() -> Option<Inner> {
        // A process relaunched by the updater retries briefly: the instance it replaced may not have
        // exited and released the mutex yet.
        let attempts = attempts();
        for _ in 0..attempts {
            // A global name; on success the handle is deliberately never closed, so the mutex lives
            // for the whole process (the OS releases it on exit).
            unsafe {
                match CreateMutexW(None, false, w!("RustGrid.SingleInstance")) {
                    Ok(handle) => {
                        if GetLastError() != ERROR_ALREADY_EXISTS {
                            return Some(Inner);
                        }
                        // Another instance owns the mutex: drop our reference and wait for it.
                        let _ = CloseHandle(handle);
                    }
                    // If the mutex cannot be created for any reason, fail open and let the app run.
                    Err(_) => return Some(Inner),
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }

    fn attempts() -> u32 {
        if std::env::var_os("RUSTGRID_RESTARTED").is_some() {
            100
        } else {
            1
        }
    }
}

#[cfg(unix)]
mod imp {
    use std::fs::{File, OpenOptions};
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    pub(super) struct Inner {
        _file: Option<File>,
    }

    pub(super) fn acquire() -> Option<Inner> {
        let Some(dir) = super::private_runtime_dir() else {
            // Cannot create a private directory: fail open rather than locking the user out.
            return Some(Inner { _file: None });
        };
        let path = dir.join("single-instance.lock");
        // A process relaunched by the updater retries briefly: the instance it replaced may not have
        // exited and released the lock yet.
        let attempts = if std::env::var_os("RUSTGRID_RESTARTED").is_some() {
            100
        } else {
            1
        };
        for _ in 0..attempts {
            let file = match OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .custom_flags_no_follow()
                .open(&path)
            {
                Ok(file) => file,
                // Cannot open the lock file: fail open rather than locking the user out.
                Err(_) => return Some(Inner { _file: None }),
            };
            // A non-blocking exclusive lock; the OS drops it when the process exits.
            let locked =
                unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
            if locked {
                return Some(Inner { _file: Some(file) });
            }
            drop(file);
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }

    /// Unix-only helper so the lock file is never opened through a symlink.
    trait NoFollow {
        fn custom_flags_no_follow(&mut self) -> &mut Self;
    }

    impl NoFollow for OpenOptions {
        fn custom_flags_no_follow(&mut self) -> &mut Self {
            use std::os::unix::fs::OpenOptionsExt as _;
            self.custom_flags(libc::O_NOFOLLOW)
        }
    }
}
