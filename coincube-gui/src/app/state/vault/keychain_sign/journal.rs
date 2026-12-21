//! Local references to encrypted Mobile requests. The PSBT stays in the
//! daemon and the response stays in Connect until it can be collected.
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use coincube_core::miniscript::bitcoin::{
    bip32::Fingerprint,
    hashes::{sha256, Hash},
    Txid,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Request {
    pub session_id: Uuid,
    pub request_id: Uuid,
    pub vault_id: u64,
    pub fingerprint: Fingerprint,
    pub key_id: u64,
    pub device_id: String,
}

#[derive(Clone)]
pub(super) struct Journal(PathBuf);

impl Journal {
    pub fn new(
        chain_dir: &Path,
        endpoint: &str,
        cube: &str,
        creator: &str,
        transaction: Txid,
    ) -> Self {
        let scope = serde_json::to_vec(&(endpoint, cube, creator, transaction))
            .expect("serializing primitive journal scope");
        Self(
            chain_dir
                .join("mobile-signing-v1")
                .join(sha256::Hash::hash(&scope).to_string()),
        )
    }

    pub fn save(&self, request: &Request) -> io::Result<()> {
        fs::create_dir_all(&self.0)?;
        let mut file = tempfile::NamedTempFile::new_in(&self.0)?;
        file.write_all(&serde_json::to_vec(request)?)?;
        file.as_file().sync_all()?;
        file.persist_noclobber(self.path(request.session_id))?;
        Ok(())
    }

    pub fn read(&self) -> io::Result<Vec<Request>> {
        let paths = match fs::read_dir(&self.0) {
            Ok(paths) => paths,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let mut requests = Vec::new();
        for path in paths {
            let path = path?.path();
            let Some(session_id) = path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| Uuid::parse_str(name).ok())
            else {
                continue;
            };
            match fs::read(&path).and_then(|bytes| {
                serde_json::from_slice::<Request>(&bytes).map_err(io::Error::from)
            }) {
                Ok(request) if request.session_id == session_id => requests.push(request),
                Ok(_) | Err(_) => tracing::warn!("Ignoring invalid Mobile signing reference"),
            }
        }
        Ok(requests)
    }

    pub fn remove(&self, session_id: &str) -> io::Result<()> {
        let Ok(session_id) = Uuid::parse_str(session_id) else {
            return Ok(());
        };
        match fs::remove_file(self.path(session_id)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    fn path(&self, session_id: Uuid) -> PathBuf {
        self.0.join(session_id.to_string())
    }
}
