//! Encryption of the saved database passwords (`secrets.json`), keyed by a 32-byte random key.
//!
//! The key lives in the OS credential store on macOS and Windows, where it persists across reboots
//! and is protected by the platform (Keychain / Credential Manager). Linux has no equivalent store
//! that is both persistent and dependency-free, so it keeps a `0600` key file — but never next to
//! the ciphertext in a world-readable state: the directory is `0700`, every write is atomic, and
//! the ciphertext is bound to its connection id with AEAD associated data so a blob cannot be
//! copied onto another profile.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, Generate, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};

use crate::{ConfigError, ConfigResult};

const SECRETS_FILE: &str = "secrets.json";
const KEY_FILE: &str = "secret.key";
/// 1 = ciphertext with no associated data; 2 = the connection id is authenticated as AAD, so a
/// ciphertext cannot be moved to another connection.
const SECRETS_VERSION: u32 = 2;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
/// Service and account name in the OS credential store. Only the platforms (and the build modes)
/// that actually open a credential store need them.
#[cfg(all(not(test), any(target_os = "macos", target_os = "windows")))]
const KEYRING_SERVICE: &str = "rustgrid";
#[cfg(all(not(test), any(target_os = "macos", target_os = "windows")))]
const KEYRING_USER: &str = "secrets-key";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SecretsFile {
    version: u32,
    #[serde(default)]
    secrets: BTreeMap<String, String>,
}

pub(crate) fn load(root: &Path) -> ConfigResult<BTreeMap<String, String>> {
    let path = root.join(SECRETS_FILE);
    if !path.exists() {
        return Ok(BTreeMap::new());
    }

    let contents = fs::read_to_string(path)?;
    let file: SecretsFile = serde_json::from_str(&contents)?;
    let cipher = cipher_for(root)?;

    let mut secrets = BTreeMap::new();
    for (id, encoded) in file.secrets {
        match decrypt(&cipher, &id, &encoded, file.version) {
            Some(password) => {
                secrets.insert(id, password);
            }
            // Do not drop a password silently: the connection will prompt again, and the log
            // records which stored secret could not be read.
            None => tracing::warn!(
                connection = %id,
                "the saved password could not be decrypted; it will be requested again"
            ),
        }
    }

    Ok(secrets)
}

pub(crate) fn save(root: &Path, secrets: &BTreeMap<String, String>) -> ConfigResult<()> {
    fs::create_dir_all(root)?;
    restrict_directory(root);
    let cipher = cipher_for(root)?;

    let mut encoded = BTreeMap::new();
    for (id, password) in secrets {
        encoded.insert(id.clone(), encrypt(&cipher, id, password)?);
    }

    let file = SecretsFile {
        version: SECRETS_VERSION,
        secrets: encoded,
    };
    let contents = serde_json::to_string_pretty(&file)?;
    write_private(&root.join(SECRETS_FILE), contents.as_bytes())
}

fn cipher_for(root: &Path) -> ConfigResult<XChaCha20Poly1305> {
    let key = load_or_create_key(root)?;
    XChaCha20Poly1305::new_from_slice(&key).map_err(|_| ConfigError::Crypto)
}

/// The key, from the OS store when there is one, else from the 0600 key file.
fn load_or_create_key(root: &Path) -> ConfigResult<Vec<u8>> {
    if let Some(key) = os_store_load_or_create(root)? {
        return Ok(key);
    }
    file_key_load_or_create(root)
}

/// The OS credential store on the platforms where it persists across reboots. Returns `None` when
/// there is no usable store, so the caller falls back to the key file. Test builds never touch the
/// developer's real Keychain/Credential Manager.
#[cfg(all(not(test), any(target_os = "macos", target_os = "windows")))]
fn os_store_load_or_create(root: &Path) -> ConfigResult<Option<Vec<u8>>> {
    let entry = match keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER) {
        Ok(entry) => entry,
        Err(error) => {
            tracing::warn!(%error, "the OS credential store is unavailable; using the key file");
            return Ok(None);
        }
    };
    match entry.get_password() {
        Ok(encoded) => {
            if let Ok(bytes) = STANDARD.decode(encoded.trim())
                && bytes.len() == KEY_LEN
            {
                return Ok(Some(bytes));
            }
            // A malformed entry must not silently mint a new key (that would make every stored
            // password undecryptable). Fall through so an existing key file can still be migrated.
            tracing::warn!("the OS credential store holds an unusable RustGrid key");
        }
        Err(keyring::Error::NoEntry) => {}
        Err(error) => {
            tracing::warn!(%error, "could not read the OS credential store; using the key file");
            return Ok(None);
        }
    }

    // First run, or a migration from an older build: move the existing key file into the store, or
    // create a new key.
    let key = match read_key_file(root) {
        Some(key) => key,
        None => Key::generate().as_slice().to_vec(),
    };
    if entry.set_password(&STANDARD.encode(&key)).is_err() {
        return Ok(None);
    }
    // The key now lives in the OS store; drop the copy on disk.
    let _ = fs::remove_file(root.join(KEY_FILE));
    Ok(Some(key))
}

#[cfg(any(test, not(any(target_os = "macos", target_os = "windows"))))]
fn os_store_load_or_create(_root: &Path) -> ConfigResult<Option<Vec<u8>>> {
    Ok(None)
}

fn file_key_load_or_create(root: &Path) -> ConfigResult<Vec<u8>> {
    if let Some(key) = read_key_file(root) {
        return Ok(key);
    }

    fs::create_dir_all(root)?;
    restrict_directory(root);
    let key = Key::generate().as_slice().to_vec();
    write_private(&root.join(KEY_FILE), &key)?;
    Ok(key)
}

/// The key file, when it exists and has the expected length.
fn read_key_file(root: &Path) -> Option<Vec<u8>> {
    let bytes = fs::read(root.join(KEY_FILE)).ok()?;
    (bytes.len() == KEY_LEN).then_some(bytes)
}

fn encrypt(cipher: &XChaCha20Poly1305, id: &str, plaintext: &str) -> ConfigResult<String> {
    let nonce = XNonce::generate();
    let mut blob = nonce.as_slice().to_vec();
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad: id.as_bytes(),
            },
        )
        .map_err(|_| ConfigError::Crypto)?;
    blob.extend_from_slice(&ciphertext);
    Ok(STANDARD.encode(blob))
}

fn decrypt(cipher: &XChaCha20Poly1305, id: &str, encoded: &str, version: u32) -> Option<String> {
    let blob = STANDARD.decode(encoded).ok()?;
    if blob.len() <= NONCE_LEN {
        return None;
    }

    let nonce = XNonce::try_from(&blob[..NONCE_LEN]).ok()?;
    let ciphertext = &blob[NONCE_LEN..];
    let plaintext = if version >= 2 {
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: id.as_bytes(),
                },
            )
            .ok()?
    } else {
        // Files written before version 2 carried no associated data.
        cipher.decrypt(&nonce, ciphertext).ok()?
    };
    String::from_utf8(plaintext).ok()
}

/// Write `bytes` to `path` through a sibling temporary file, so a crash never leaves a truncated
/// secret file or a mismatched key, and set the file to owner-only on Unix.
fn write_private(path: &Path, bytes: &[u8]) -> ConfigResult<()> {
    let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    // Windows refuses to rename over an existing file; removing first keeps the write atomic on
    // Unix (where rename replaces) and merely non-atomic on Windows.
    #[cfg(windows)]
    let _ = fs::remove_file(path);
    fs::rename(&temporary, path)?;
    restrict_permissions(path);
    Ok(())
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) {}

/// The configuration directory holds the key (on Linux) and every stored secret, so keep it
/// owner-only too.
#[cfg(unix)]
fn restrict_directory(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn restrict_directory(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("rustgrid-secrets-{label}-{}", std::process::id()))
    }

    #[test]
    fn round_trips_secrets_and_encrypts_plaintext() {
        let root = temp_root("round-trip");
        let _ = fs::remove_dir_all(&root);

        let mut secrets = BTreeMap::new();
        secrets.insert("conn-1".to_string(), "s3cr3t".to_string());

        save(&root, &secrets).expect("save");
        let raw = fs::read_to_string(root.join(SECRETS_FILE)).expect("read");
        assert!(!raw.contains("s3cr3t"));

        let loaded = load(&root).expect("load");
        assert_eq!(loaded, secrets);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_ciphertext_cannot_move_to_another_connection() {
        let root = temp_root("aad");
        let _ = fs::remove_dir_all(&root);

        let mut secrets = BTreeMap::new();
        secrets.insert("conn-1".to_string(), "s3cr3t".to_string());
        save(&root, &secrets).expect("save");

        // Move the ciphertext under a different connection id: the AAD check must reject it.
        let path = root.join(SECRETS_FILE);
        let raw = fs::read_to_string(&path).expect("read");
        let text = raw.replace("conn-1", "conn-2");
        std::fs::write(&path, text).expect("write");

        let loaded = load(&root).expect("load");
        assert!(loaded.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn reads_legacy_v1_secrets_without_aad() {
        let root = temp_root("legacy");
        let _ = fs::remove_dir_all(&root);

        let key = file_key_load_or_create(&root).expect("key");
        let cipher = XChaCha20Poly1305::new_from_slice(&key).expect("cipher");
        let nonce = XNonce::generate();
        let mut blob = nonce.as_slice().to_vec();
        blob.extend_from_slice(
            &cipher
                .encrypt(&nonce, b"old-secret".as_ref())
                .expect("encrypt"),
        );
        let encoded = STANDARD.encode(blob);
        let file = SecretsFile {
            version: 1,
            secrets: BTreeMap::from([("conn-1".to_string(), encoded)]),
        };
        fs::write(
            root.join(SECRETS_FILE),
            serde_json::to_string(&file).expect("json"),
        )
        .expect("write");

        let loaded = load(&root).expect("load");
        assert_eq!(loaded.get("conn-1").map(String::as_str), Some("old-secret"));

        let _ = fs::remove_dir_all(&root);
    }
}
