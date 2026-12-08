//! At-rest encryption for duress secrets (Phase 3).
//!
//! The duress code and any queued copy of it are encrypted at rest with a
//! **device key that is separate from the Cube key** (trust-posture invariant:
//! the wipe destroys Cube material, but the duress queue + code must survive it,
//! so they cannot be protected by the Cube key). The device key lives in
//! [`DEVICE_KEY_FILE`] at the data-directory root — outside the `cubes/` tree,
//! so it is never touched by [`wipe::CubeWiper`](super::wipe::CubeWiper).
//!
//! This is not a substitute for OS keychain storage; it raises the bar so a
//! casual disk read doesn't reveal the raw duress code, while keeping the code
//! recoverable across reboots without any Cube being unlocked.

use base64::Engine;
use chacha20poly1305::{
    aead::{Aead, AeadCore, OsRng},
    ChaCha20Poly1305, KeyInit, Nonce,
};
use std::convert::TryInto;
use std::io;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Filename of the device key, relative to the data-directory root.
pub const DEVICE_KEY_FILE: &str = ".app-cache.key";

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

/// A persisted 32-byte device key used to encrypt duress secrets at rest.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DeviceKey {
    key: [u8; KEY_LEN],
}

impl DeviceKey {
    /// Loads the device key from `coincube_dir` ([`DEVICE_KEY_FILE`])
    /// **without** creating one. Returns `Ok(None)` when the file is absent —
    /// the device never enrolled, or the key was removed/not-yet-restored.
    /// `Err` only on a present-but-unreadable or wrong-length file.
    ///
    /// This is the read-only accessor for the activation and drain paths, which
    /// must NEVER mint a fresh key: a new key can't decrypt a `duress_code`
    /// sealed under the original, so minting one would make the drainer drop the
    /// queued activation as "undecryptable" and clobber the slot, defeating
    /// recovery if the original key later returns. Key creation belongs to the
    /// enrollment/registration paths via [`load_or_create`](Self::load_or_create).
    pub fn load(coincube_dir: &Path) -> io::Result<Option<Self>> {
        super::migrate_legacy_root_files(coincube_dir);
        Self::load_no_migrate(coincube_dir)
    }

    /// Reads [`DEVICE_KEY_FILE`] without triggering legacy-file migration.
    /// Used internally by [`super::migrate_legacy_root_files`] and
    /// [`super::journal::WipeJournal`] after migration has already run, to
    /// prevent lock re-entrancy.
    pub(super) fn load_no_migrate(coincube_dir: &Path) -> io::Result<Option<Self>> {
        let path = super::readable_store_path(
            coincube_dir,
            super::LEGACY_DEVICE_KEY_FILE,
            DEVICE_KEY_FILE,
        );
        match super::read_store_bytes(&path, &Self::path(coincube_dir)) {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                let key: [u8; KEY_LEN] = bytes.as_slice().try_into().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{DEVICE_KEY_FILE} has unexpected length"),
                    )
                })?;
                Ok(Some(Self { key }))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Loads the device key, generating and persisting a fresh CSPRNG key on
    /// first use. The key file is created with `0o600` permissions atomically
    /// at creation time on Unix.
    ///
    /// Only the enrollment / device-registration paths may create a key — see
    /// [`load`](Self::load) for why activation and drain must not.
    pub fn load_or_create(coincube_dir: &Path) -> io::Result<Self> {
        if let Some(existing) = Self::load(coincube_dir)? {
            return Ok(existing);
        }
        let generated = Zeroizing::new(ChaCha20Poly1305::generate_key(&mut OsRng));
        let key: Zeroizing<[u8; KEY_LEN]> = Zeroizing::new((*generated).into());
        write_key(&Self::path(coincube_dir), &key)?;
        Ok(Self { key: *key })
    }

    /// Constructs a key from raw bytes (test helper / explicit injection).
    pub fn from_bytes(key: [u8; KEY_LEN]) -> Self {
        Self { key }
    }

    fn path(coincube_dir: &Path) -> PathBuf {
        coincube_dir.join(DEVICE_KEY_FILE)
    }

    /// Encrypts a plaintext secret, returning `base64(nonce || ciphertext+tag)`.
    pub fn encrypt(&self, plaintext: &str) -> Result<String, String> {
        let cipher = ChaCha20Poly1305::new((&self.key).into());
        let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
        let ciphertext = cipher
            .encrypt(&nonce, plaintext.as_bytes())
            .map_err(|e| format!("duress encrypt: {e}"))?;
        let mut blob = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        blob.extend_from_slice(nonce.as_slice());
        blob.extend_from_slice(&ciphertext);
        Ok(base64::engine::general_purpose::STANDARD.encode(blob))
    }

    /// Reverses [`encrypt`](Self::encrypt), returning a zeroizing plaintext buffer.
    pub fn decrypt(&self, envelope_b64: &str) -> io::Result<Zeroizing<String>> {
        let blob = decode_envelope(envelope_b64.as_bytes())?;
        let cipher = ChaCha20Poly1305::new((&self.key).into());
        let nonce = Nonce::from_slice(&blob[..NONCE_LEN]);
        let plaintext = Zeroizing::new(cipher.decrypt(nonce, &blob[NONCE_LEN..]).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("duress decrypt: {e}"))
        })?);
        let text = std::str::from_utf8(&plaintext).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("duress decrypt utf8: {e}"),
            )
        })?;
        Ok(Zeroizing::new(text.to_owned()))
    }
}

/// Checks the key-independent encoding and nonce/tag bounds of a sealed value.
pub(super) fn decode_envelope(bytes: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let blob = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(bytes)
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("duress decrypt b64: {e}"),
                )
            })?,
    );
    if blob.len() < NONCE_LEN + 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "duress envelope too short",
        ));
    }
    Ok(blob)
}

/// Seals a JSON document for [`DURESS_STATE_FILE`](super::DURESS_STATE_FILE),
/// [`DURESS_QUEUE_FILE`](super::DURESS_QUEUE_FILE), or
/// [`WIPE_JOURNAL_FILE`](super::journal::WIPE_JOURNAL_FILE).
///
/// When a device key already exists the bytes are always ciphertext, so a
/// later disarm does not flip the file back to grep-able JSON. `create_key`
/// mints [`DEVICE_KEY_FILE`] only for a payload that actually carries
/// enrollment; an empty queue on a device that never enrolled stays plaintext
/// and does not plant a key.
pub fn seal_json(coincube_dir: &Path, json: &str, create_key: bool) -> io::Result<Vec<u8>> {
    let key = if create_key {
        Some(DeviceKey::load_or_create(coincube_dir)?)
    } else {
        DeviceKey::load(coincube_dir)?
    };
    match key {
        Some(key) => {
            let sealed = key.encrypt(json).map_err(io::Error::other)?;
            Ok(sealed.into_bytes())
        }
        None => Ok(json.as_bytes().to_vec()),
    }
}

/// Opens a sealed duress file. A leading `{` or `[` is legacy plaintext JSON.
/// Anything else is a base64 envelope under [`DEVICE_KEY_FILE`], which is
/// loaded and never created here.
pub fn open_json(coincube_dir: &Path, bytes: &[u8]) -> io::Result<Vec<u8>> {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| bytes[i])
        .unwrap_or(0);
    if start == b'{' || start == b'[' {
        return Ok(bytes.to_vec());
    }
    let text =
        std::str::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let key = DeviceKey::load(coincube_dir)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("encrypted state file but {DEVICE_KEY_FILE} is absent"),
        )
    })?;
    let plain = key.decrypt(text.trim())?;
    Ok(plain.as_bytes().to_vec())
}

fn write_key(path: &Path, key: &[u8; KEY_LEN]) -> io::Result<()> {
    super::write_bytes_atomic(path, key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let k = DeviceKey::from_bytes([7u8; KEY_LEN]);
        let ct = k.encrypt("deadbeefcafebabe").unwrap();
        assert_ne!(ct, "deadbeefcafebabe", "ciphertext must not be plaintext");
        assert_eq!(k.decrypt(&ct).unwrap().as_str(), "deadbeefcafebabe");
    }

    #[test]
    fn nonce_makes_ciphertext_unique() {
        let k = DeviceKey::from_bytes([9u8; KEY_LEN]);
        assert_ne!(k.encrypt("same").unwrap(), k.encrypt("same").unwrap());
    }

    #[test]
    fn wrong_key_fails() {
        let a = DeviceKey::from_bytes([1u8; KEY_LEN]);
        let b = DeviceKey::from_bytes([2u8; KEY_LEN]);
        let ct = a.encrypt("secret").unwrap();
        assert!(b.decrypt(&ct).is_err());
    }

    #[test]
    fn unmigrated_key_is_read_without_replacing_the_current_key() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join(super::super::LEGACY_DEVICE_KEY_FILE);
        std::fs::write(&legacy, [1; KEY_LEN]).unwrap();
        assert_eq!(
            DeviceKey::load_no_migrate(dir.path()).unwrap().unwrap().key,
            [1; KEY_LEN]
        );
        assert!(!DeviceKey::path(dir.path()).exists());
        std::fs::write(DeviceKey::path(dir.path()), [2; KEY_LEN]).unwrap();
        assert_eq!(
            DeviceKey::load_no_migrate(dir.path()).unwrap().unwrap().key,
            [2; KEY_LEN]
        );
    }

    #[test]
    fn load_or_create_persists_and_reloads() {
        let dir = std::env::temp_dir().join(format!(
            "coincube-duress-key-{}-{:p}",
            std::process::id(),
            &0u8
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let k1 = DeviceKey::load_or_create(&dir).unwrap();
        let ct = k1.encrypt("x").unwrap();
        // Reload must read the same key and decrypt prior ciphertext.
        let k2 = DeviceKey::load_or_create(&dir).unwrap();
        assert_eq!(k2.decrypt(&ct).unwrap().as_str(), "x");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_returns_none_when_absent_and_never_creates() {
        let dir = std::env::temp_dir().join(format!(
            "coincube-duress-key-loadonly-{}-{:p}",
            std::process::id(),
            &0u8
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Absent → None, and the call must NOT mint a key file.
        assert!(DeviceKey::load(&dir).unwrap().is_none());
        assert!(
            !DeviceKey::path(&dir).exists(),
            "load() must not create {}",
            DEVICE_KEY_FILE
        );
        // After a create, load() reads the same key (decrypts prior ciphertext).
        let created = DeviceKey::load_or_create(&dir).unwrap();
        let ct = created.encrypt("y").unwrap();
        let loaded = DeviceKey::load(&dir)
            .unwrap()
            .expect("present after create");
        assert_eq!(loaded.decrypt(&ct).unwrap().as_str(), "y");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn device_key_zeroizes_key_bytes() {
        let mut k = DeviceKey::from_bytes([0xAB; KEY_LEN]);
        k.zeroize();
        assert_eq!(k.key, [0u8; KEY_LEN]);
    }

    #[cfg(unix)]
    #[test]
    fn sensitive_duress_files_are_created_with_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "coincube-duress-perms-{}-{:p}",
            std::process::id(),
            &0u8
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let _key = DeviceKey::load_or_create(&dir).unwrap();
        let _fp = super::super::device_fingerprint(&dir).unwrap();
        let state = super::super::DuressLocalState {
            enrolled: true,
            ..Default::default()
        };
        state.save(&dir).unwrap();
        let q = super::super::queue::DuressQueue::new(&dir);
        q.enqueue(super::super::PendingActivation {
            account_id: "acct_1".to_string(),
            duress_code: "enc:abc".to_string(),
            enqueued_at: chrono::Utc::now(),
            attempts: 0,
        })
        .unwrap();
        let j = super::super::journal::WipeJournal::new(&dir);
        j.mark_pending_activation("acct_1").unwrap();

        for name in [
            DEVICE_KEY_FILE,
            super::super::DURESS_STATE_FILE,
            super::super::DURESS_QUEUE_FILE,
            super::super::journal::WIPE_JOURNAL_FILE,
            ".cleanup-coordination",
            super::super::DEVICE_FINGERPRINT_FILE,
        ] {
            let mode = std::fs::metadata(dir.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o600,
                "{name} must be created with 0o600 permissions, got {mode:o}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
