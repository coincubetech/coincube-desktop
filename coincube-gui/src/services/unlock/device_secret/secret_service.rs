//! Binary writes through keyring 3.3.0's public Secret Service lookup helpers.
//! Keep its entry identity, legacy lookup, unlocking and ambiguity handling;
//! override only the MIME sent with device-secret bytes. Stock password writes
//! remain text, and reads/deletes continue to use the stock keyring API.

use keyring::{Error, Result};

/// Only an absent item permits creation. Every other update error must survive.
fn write_binary_secret(
    bytes: &[u8],
    update: impl FnOnce(&[u8], &str) -> Result<()>,
    create: impl FnOnce(&[u8], &str) -> Result<()>,
) -> Result<()> {
    const CONTENT_TYPE: &str = "application/octet-stream";
    match update(bytes, CONTENT_TYPE) {
        Ok(()) => Ok(()),
        Err(Error::NoEntry) => create(bytes, CONTENT_TYPE),
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "linux")]
pub(super) fn store(entry: &keyring::Entry, bytes: &[u8]) -> Result<()> {
    use dbus_secret_service::{EncryptionType, SecretService};
    use keyring::secret_service::{create_collection, decode_error, get_collection, SsCredential};

    let credential = entry
        .get_credential()
        .downcast_ref::<SsCredential>()
        .ok_or_else(|| Error::Invalid("credential".into(), "expected Secret Service".into()))?;
    write_binary_secret(
        bytes,
        |bytes, content_type| {
            credential
                .map_matching_items(
                    |item| item.set_secret(bytes, content_type).map_err(decode_error),
                    true,
                )
                .map(|_| ())
        },
        |bytes, content_type| {
            let target = credential
                .attributes
                .get("target")
                .ok_or_else(|| Error::Invalid("target".into(), "cannot be empty".into()))?;
            let service = SecretService::connect(EncryptionType::Plain)
                .map_err(|error| Error::PlatformFailure(Box::new(error)))?;
            let collection = get_collection(&service, target)
                .or_else(|_| create_collection(&service, target))?;
            let attributes = credential
                .attributes
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str()))
                .collect();
            collection
                .create_item(&credential.label, attributes, bytes, true, content_type)
                .map(|_| ())
                .map_err(|error| Error::PlatformFailure(Box::new(error)))
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn outgoing_create_and_update_are_binary_and_preserve_bytes() {
        let stored = RefCell::new(None::<Vec<u8>>);
        let writes = RefCell::new(Vec::new());
        let first = rand::random::<[u8; 32]>();
        let mut updated = rand::random::<[u8; 32]>();
        while updated == first {
            updated = rand::random();
        }
        for value in [first, updated] {
            write_binary_secret(
                &value,
                |bytes, content_type| {
                    assert_eq!(content_type, "application/octet-stream");
                    if stored.borrow().is_none() {
                        return Err(Error::NoEntry);
                    }
                    stored.replace(Some(bytes.to_vec()));
                    writes.borrow_mut().push("update");
                    Ok(())
                },
                |bytes, content_type| {
                    assert_eq!(content_type, "application/octet-stream");
                    assert!(stored.borrow().is_none());
                    stored.replace(Some(bytes.to_vec()));
                    writes.borrow_mut().push("create");
                    Ok(())
                },
            )
            .unwrap();
            assert!(stored.borrow().as_deref() == Some(value.as_slice()));
        }
        assert_eq!(*writes.borrow(), ["create", "update"]);
    }

    #[test]
    fn an_update_error_never_creates_or_falls_back() {
        for error in [
            Error::Invalid("test".into(), "test".into()),
            Error::Ambiguous(Vec::new()),
            Error::NoStorageAccess(Box::new(std::io::Error::other("locked"))),
        ] {
            let expected = std::mem::discriminant(&error);
            let actual = write_binary_secret(
                &rand::random::<[u8; 32]>(),
                |_, _| Err(error),
                |_, _| panic!("only NoEntry may create an item"),
            )
            .unwrap_err();
            assert_eq!(std::mem::discriminant(&actual), expected);
        }
    }
}
