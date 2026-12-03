//! The Recovery Kit file (`.cubekit`).
//!
//! A kit file holds a Recovery Kit's two encrypted parts, the seed and, when
//! the Cube has one, the wallet descriptor, so a user can keep the kit offline
//! and restore without Connect. Each part is the same base64 envelope
//! ([`super::envelope`]) that Connect stores in `encrypted_cube_seed` and
//! `encrypted_wallet_descriptor`, so one [`pack`] call can feed both the file
//! and a Connect upload.
//!
//! ```text
//! {
//!   "format": "coincube-recovery-kit",
//!   "version": 1,
//!   "cube_id": "<the id both parts are bound to>",
//!   "network": "bitcoin",
//!   "created_at": "2026-12-02T18:04:05Z",
//!   "includes_wallet_descriptor": true,
//!   "encrypted_cube_seed": "<base64 envelope>",
//!   "encrypted_wallet_descriptor": "<base64 envelope>"
//! }
//! ```
//!
//! The first six fields are plain metadata. They let the reader refuse a file
//! that is not a kit, a kit from a newer format and a kit for another network
//! before it asks for the password ([`read_header`]). None of them is trusted:
//! `cube_id` is part of each envelope's authenticated data, and [`unpack`]
//! checks `network` and `includes_wallet_descriptor` against what decrypts.
//!
//! This module is UI-free and network-free, and it never logs.

use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::envelope::{encrypt, KdfParams};
use super::plaintext::{SeedBlob, BLOB_VERSION};
use super::restore::{
    decrypt_seed_blob, decrypt_wallet_descriptor_blob, RecoveredWalletBlob, RestoreError,
};

/// The file extension, without the dot.
pub const KIT_FILE_EXTENSION: &str = "cubekit";

/// The `format` value every kit file carries.
pub const KIT_FILE_FORMAT: &str = "coincube-recovery-kit";

/// The file format version this client reads and writes.
pub const KIT_FILE_VERSION: u32 = 1;

/// Larger than any real kit by orders of magnitude. A bigger file is refused
/// before it is parsed.
pub const MAX_KIT_FILE_BYTES: usize = 1024 * 1024;

/// The Argon2id cost [`pack`] seals both parts with: the same as a kit made
/// for Connect.
const PACK_PARAMS: KdfParams = KdfParams::SEED;

/// Why a kit file could not be written or read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KitFileError {
    /// The bytes are not a Recovery Kit file at all.
    NotAKitFile,
    /// A kit file in a format this client does not read, usually a newer one.
    UnsupportedVersion { found: u64 },
    /// The file names itself a kit but its fields are missing or disagree
    /// with what decrypted.
    Damaged,
    /// A part did not decrypt: the password is wrong or the file was changed.
    /// The two are not told apart, by design (see [`super::RecoveryError`]).
    BadPasswordOrCorrupt,
    /// A part decrypted but holds contents this client does not read, such as
    /// a newer blob version.
    UnsupportedContents(String),
    /// The kit could not be written. Never carries secrets.
    Write(String),
}

impl std::fmt::Display for KitFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAKitFile => write!(f, "not a COINCUBE Recovery Kit file"),
            Self::UnsupportedVersion { found } => write!(
                f,
                "Recovery Kit file version {found} is not supported by this client"
            ),
            Self::Damaged => write!(f, "the Recovery Kit file is damaged"),
            Self::BadPasswordOrCorrupt => write!(
                f,
                "the recovery password is incorrect or the Recovery Kit file is damaged"
            ),
            Self::UnsupportedContents(what) => {
                write!(f, "the Recovery Kit holds unsupported contents: {what}")
            }
            Self::Write(why) => write!(f, "could not write the Recovery Kit: {why}"),
        }
    }
}

impl std::error::Error for KitFileError {}

/// Whether a kit brings back the Cube alone or the Cube and its wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KitCompleteness {
    /// Seed only.
    Partial,
    /// Seed and wallet descriptor.
    Full,
}

/// A kit file's plain metadata. Read it with [`read_header`] before asking
/// for the password. Treat every field as a claim until [`unpack`] succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KitFileHeader {
    /// The file format version.
    pub version: u32,
    /// The id both parts are bound to: the Connect Cube id for a Cube that
    /// has one, otherwise the Cube's local id.
    pub cube_id: String,
    /// The network name as the seed part records it, such as `bitcoin`.
    pub network: String,
    /// When the kit was made, RFC 3339 in UTC.
    pub created_at: String,
    /// Whether the kit holds the wallet descriptor part.
    pub includes_wallet_descriptor: bool,
}

impl KitFileHeader {
    pub fn completeness(&self) -> KitCompleteness {
        if self.includes_wallet_descriptor {
            KitCompleteness::Full
        } else {
            KitCompleteness::Partial
        }
    }
}

/// A freshly sealed kit: both parts encrypted under one password in one call.
///
/// The two envelope strings are exactly what Connect stores, so the caller
/// can upload them and write [`PackedKit::to_file_bytes`] from the same seal.
#[derive(Debug, Clone)]
pub struct PackedKit {
    pub header: KitFileHeader,
    pub encrypted_cube_seed: String,
    pub encrypted_wallet_descriptor: Option<String>,
}

impl PackedKit {
    /// The kit file's bytes.
    pub fn to_file_bytes(&self) -> Result<Vec<u8>, KitFileError> {
        let file = KitFileJson {
            format: KIT_FILE_FORMAT.to_string(),
            version: u64::from(self.header.version),
            cube_id: self.header.cube_id.clone(),
            network: self.header.network.clone(),
            created_at: self.header.created_at.clone(),
            includes_wallet_descriptor: self.header.includes_wallet_descriptor,
            encrypted_cube_seed: self.encrypted_cube_seed.clone(),
            encrypted_wallet_descriptor: self.encrypted_wallet_descriptor.clone(),
        };
        let mut bytes = serde_json::to_vec_pretty(&file)
            .map_err(|e| KitFileError::Write(format!("serialize kit file: {e}")))?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

/// What a kit file held once its password opened it.
#[derive(Debug)]
pub struct UnpackedKit {
    pub header: KitFileHeader,
    pub seed: SeedBlob,
    pub wallet: Option<RecoveredWalletBlob>,
}

impl UnpackedKit {
    pub fn completeness(&self) -> KitCompleteness {
        if self.wallet.is_some() {
            KitCompleteness::Full
        } else {
            KitCompleteness::Partial
        }
    }
}

#[derive(Serialize, Deserialize)]
struct KitFileJson {
    format: String,
    version: u64,
    cube_id: String,
    network: String,
    created_at: String,
    includes_wallet_descriptor: bool,
    encrypted_cube_seed: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    encrypted_wallet_descriptor: Option<String>,
}

/// Seals a Recovery Kit: the seed part, and the wallet descriptor part when
/// there is one, both freshly encrypted under `password` and bound to
/// `cube_id`. There is no way to seal the wallet part on its own.
///
/// `cube_id` is the Connect Cube id for a Cube registered with Connect, so
/// the same parts can be uploaded there, and the Cube's local id otherwise.
pub fn pack(
    seed: &SeedBlob,
    wallet: Option<&RecoveredWalletBlob>,
    password: &Zeroizing<String>,
    cube_id: &str,
    created_at: DateTime<Utc>,
) -> Result<PackedKit, KitFileError> {
    pack_with_params(seed, wallet, password, cube_id, created_at, PACK_PARAMS)
}

fn pack_with_params(
    seed: &SeedBlob,
    wallet: Option<&RecoveredWalletBlob>,
    password: &Zeroizing<String>,
    cube_id: &str,
    created_at: DateTime<Utc>,
    params: KdfParams,
) -> Result<PackedKit, KitFileError> {
    if cube_id.is_empty() {
        return Err(KitFileError::Write("the Cube has no id".to_string()));
    }
    if seed.version != BLOB_VERSION {
        return Err(KitFileError::Write(format!(
            "seed blob version {} is not the version this client writes",
            seed.version
        )));
    }
    if let Some(wallet) = wallet {
        let cube = wallet_cube(wallet);
        if cube.0 != seed.cube.uuid || cube.1 != seed.cube.network {
            return Err(KitFileError::Write(
                "the wallet descriptor belongs to another Cube or network".to_string(),
            ));
        }
    }

    // The serialized seed blob is a second copy of the phrase, so it is wiped
    // on drop like the blob itself.
    let seed_bytes: Zeroizing<Vec<u8>> = Zeroizing::new(
        serde_json::to_vec(seed)
            .map_err(|e| KitFileError::Write(format!("serialize seed: {e}")))?,
    );
    let encrypted_cube_seed = encrypt(&seed_bytes, password, params, cube_id)
        .map_err(|e| KitFileError::Write(format!("encrypt seed: {e}")))?;

    let encrypted_wallet_descriptor = match wallet {
        None => None,
        Some(wallet) => {
            let bytes: Zeroizing<Vec<u8>> = Zeroizing::new(
                match wallet {
                    RecoveredWalletBlob::Vault(blob) => serde_json::to_vec(blob),
                    RecoveredWalletBlob::Imported(blob) => serde_json::to_vec(blob),
                }
                .map_err(|e| KitFileError::Write(format!("serialize descriptor: {e}")))?,
            );
            Some(
                encrypt(&bytes, password, params, cube_id)
                    .map_err(|e| KitFileError::Write(format!("encrypt descriptor: {e}")))?,
            )
        }
    };

    Ok(PackedKit {
        header: KitFileHeader {
            version: KIT_FILE_VERSION,
            cube_id: cube_id.to_string(),
            network: seed.cube.network.clone(),
            created_at: created_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            includes_wallet_descriptor: encrypted_wallet_descriptor.is_some(),
        },
        encrypted_cube_seed,
        encrypted_wallet_descriptor,
    })
}

/// Reads a kit file's plain metadata without the password.
///
/// Refuses bytes that are not a kit file and a kit in a format this client
/// does not read. The caller compares [`KitFileHeader::network`] with the
/// network it is restoring on.
pub fn read_header(bytes: &[u8]) -> Result<KitFileHeader, KitFileError> {
    parse(bytes).map(|file| header_of(&file))
}

/// Opens a kit file with its password.
///
/// Returns the seed, the wallet descriptor when the kit holds one, and the
/// header. Nothing is returned unless every part the file holds decrypts
/// under `password` and agrees with the file's plain metadata.
pub fn unpack(bytes: &[u8], password: &Zeroizing<String>) -> Result<UnpackedKit, KitFileError> {
    let file = parse(bytes)?;
    let header = header_of(&file);

    let seed = decrypt_seed_blob(&file.encrypted_cube_seed, password, &file.cube_id)
        .map_err(open_error)?;
    let wallet = match &file.encrypted_wallet_descriptor {
        None => None,
        Some(part) => Some(
            decrypt_wallet_descriptor_blob(part, password, &file.cube_id).map_err(open_error)?,
        ),
    };

    // The plain metadata is not authenticated. Believe it only where it
    // matches what the password opened.
    if seed.cube.network != header.network {
        return Err(KitFileError::Damaged);
    }
    if let Some(wallet) = &wallet {
        let cube = wallet_cube(wallet);
        if cube.0 != seed.cube.uuid || cube.1 != seed.cube.network {
            return Err(KitFileError::Damaged);
        }
    }

    Ok(UnpackedKit {
        header,
        seed,
        wallet,
    })
}

/// The name a kit file is saved under: `{Cube name} Recovery Kit {date}.cubekit`.
///
/// Characters a file system refuses are replaced, so the name is safe on
/// macOS, Windows and Linux.
pub fn file_name(cube_name: &str, date: NaiveDate) -> String {
    const MAX_NAME_CHARS: usize = 60;
    let cleaned: String = cube_name
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '-',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect();
    let cleaned = cleaned
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_matches(|c| c == '.' || c == ' ')
        .chars()
        .take(MAX_NAME_CHARS)
        .collect::<String>();
    let cleaned = cleaned.trim_end();
    let name = if cleaned.is_empty() { "Cube" } else { cleaned };
    format!(
        "{name} Recovery Kit {}.{KIT_FILE_EXTENSION}",
        date.format("%Y-%m-%d")
    )
}

fn parse(bytes: &[u8]) -> Result<KitFileJson, KitFileError> {
    if bytes.len() > MAX_KIT_FILE_BYTES {
        return Err(KitFileError::NotAKitFile);
    }
    // Look at the format and version alone first, so a kit from a newer
    // format is named as such even when its other fields have changed.
    #[derive(Deserialize)]
    struct Tag {
        format: String,
        version: u64,
    }
    let tag: Tag = serde_json::from_slice(bytes).map_err(|_| KitFileError::NotAKitFile)?;
    if tag.format != KIT_FILE_FORMAT {
        return Err(KitFileError::NotAKitFile);
    }
    if tag.version != u64::from(KIT_FILE_VERSION) {
        return Err(KitFileError::UnsupportedVersion { found: tag.version });
    }
    let file: KitFileJson = serde_json::from_slice(bytes).map_err(|_| KitFileError::Damaged)?;
    if file.cube_id.is_empty()
        || file.network.is_empty()
        || file.encrypted_cube_seed.is_empty()
        || file.encrypted_wallet_descriptor.as_deref() == Some("")
        || file.includes_wallet_descriptor != file.encrypted_wallet_descriptor.is_some()
    {
        return Err(KitFileError::Damaged);
    }
    Ok(file)
}

fn header_of(file: &KitFileJson) -> KitFileHeader {
    KitFileHeader {
        // `parse` accepted this version, so it fits.
        version: KIT_FILE_VERSION,
        cube_id: file.cube_id.clone(),
        network: file.network.clone(),
        created_at: file.created_at.clone(),
        includes_wallet_descriptor: file.includes_wallet_descriptor,
    }
}

/// The Cube id and network a wallet blob says it belongs to.
fn wallet_cube(wallet: &RecoveredWalletBlob) -> (&str, &str) {
    let cube = match wallet {
        RecoveredWalletBlob::Vault(blob) => &blob.cube,
        RecoveredWalletBlob::Imported(blob) => &blob.cube,
    };
    (&cube.uuid, &cube.network)
}

/// A part that will not open is a wrong password or a changed file, and the
/// two are reported as one. Only a part that opened and then failed to parse
/// is reported differently.
fn open_error(e: RestoreError) -> KitFileError {
    match e {
        RestoreError::BlobParse(what) => KitFileError::UnsupportedContents(what),
        _ => KitFileError::BadPasswordOrCorrupt,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::recovery::plaintext::{
        DescriptorBlob, DescriptorBlobCube, DescriptorBlobSigner, DescriptorBlobVault,
        SeedBlobCube, SeedBlobMnemonic,
    };
    use crate::services::recovery::{decrypt_descriptor_blob, RecoveryError};

    // Cheap Argon2id cost so the suite stays fast. `pack` itself uses
    // `KdfParams::SEED`; `pack_uses_the_connect_kit_cost` pins that.
    const TEST_PARAMS: KdfParams = KdfParams {
        memory_kib: 512,
        t_cost: 1,
        p_cost: 1,
    };
    const CUBE_ID: &str = "4217";
    const CUBE_UUID: &str = "0e2b7d0a-3f5c-4a67-9d1e-2b6c8f4a1d33";
    const PHRASE: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn password() -> Zeroizing<String> {
        Zeroizing::new("MapleOrbit27Canyon".to_string())
    }

    fn made_at() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-02T18:04:05Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn seed() -> SeedBlob {
        SeedBlob {
            version: BLOB_VERSION,
            cube: SeedBlobCube {
                uuid: CUBE_UUID.to_string(),
                name: "Family Cube".to_string(),
                network: "bitcoin".to_string(),
                created_at: "2026-11-30T09:00:00Z".to_string(),
                lightning_address: None,
            },
            mnemonic: SeedBlobMnemonic {
                phrase: PHRASE.to_string(),
                language: "en".to_string(),
            },
        }
    }

    fn vault_on(uuid: &str, network: &str) -> RecoveredWalletBlob {
        RecoveredWalletBlob::Vault(DescriptorBlob {
            version: BLOB_VERSION,
            cube: DescriptorBlobCube {
                uuid: uuid.to_string(),
                network: network.to_string(),
            },
            vault: DescriptorBlobVault {
                name: "Family Vault".to_string(),
                descriptor: "wsh(sortedmulti(2,[7c3a91e2/48'/0'/0'/2']xpubA/<0;1>/*,[d1f04b77/48'/0'/0'/2']xpubB/<0;1>/*))#q8x3k2lm".to_string(),
                change_descriptor: None,
                signers: vec![DescriptorBlobSigner {
                    name: "Laptop".to_string(),
                    fingerprint: "7c3a91e2".to_string(),
                    xpub: "xpubA".to_string(),
                }],
                birthday: Some(871_000),
            },
        })
    }

    fn vault() -> RecoveredWalletBlob {
        vault_on(CUBE_UUID, "bitcoin")
    }

    fn packed(wallet: Option<&RecoveredWalletBlob>) -> PackedKit {
        pack_with_params(
            &seed(),
            wallet,
            &password(),
            CUBE_ID,
            made_at(),
            TEST_PARAMS,
        )
        .unwrap()
    }

    /// The file as JSON, for tests that change one field.
    fn json(kit: &PackedKit) -> serde_json::Value {
        serde_json::from_slice(&kit.to_file_bytes().unwrap()).unwrap()
    }

    fn bytes(value: &serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    #[test]
    fn a_partial_kit_round_trips() {
        let file = packed(None).to_file_bytes().unwrap();

        let header = read_header(&file).unwrap();
        assert_eq!(header.version, KIT_FILE_VERSION);
        assert_eq!(header.cube_id, CUBE_ID);
        assert_eq!(header.network, "bitcoin");
        assert_eq!(header.created_at, "2026-12-02T18:04:05Z");
        assert!(!header.includes_wallet_descriptor);
        assert_eq!(header.completeness(), KitCompleteness::Partial);

        let kit = unpack(&file, &password()).unwrap();
        assert_eq!(kit.header, header);
        assert_eq!(kit.completeness(), KitCompleteness::Partial);
        assert_eq!(kit.seed.mnemonic.phrase, PHRASE);
        assert_eq!(kit.seed.cube.uuid, CUBE_UUID);
        assert!(kit.wallet.is_none());
    }

    #[test]
    fn a_full_kit_round_trips() {
        let file = packed(Some(&vault())).to_file_bytes().unwrap();

        let header = read_header(&file).unwrap();
        assert!(header.includes_wallet_descriptor);
        assert_eq!(header.completeness(), KitCompleteness::Full);

        let kit = unpack(&file, &password()).unwrap();
        assert_eq!(kit.completeness(), KitCompleteness::Full);
        assert_eq!(kit.seed.mnemonic.phrase, PHRASE);
        match kit.wallet.unwrap() {
            RecoveredWalletBlob::Vault(blob) => {
                assert_eq!(blob.vault.name, "Family Vault");
                assert_eq!(blob.vault.birthday, Some(871_000));
                assert_eq!(blob.cube.uuid, CUBE_UUID);
            }
            RecoveredWalletBlob::Imported(_) => panic!("packed a Vault, read an imported wallet"),
        }
    }

    #[test]
    fn both_parts_are_sealed_under_the_one_password_in_one_call() {
        let kit = packed(Some(&vault()));
        let wallet_part = kit.encrypted_wallet_descriptor.as_deref().unwrap();

        // Each part opens with the password alone, and neither opens with
        // another one.
        decrypt_seed_blob(&kit.encrypted_cube_seed, &password(), CUBE_ID).unwrap();
        decrypt_descriptor_blob(wallet_part, &password(), CUBE_ID).unwrap();
        let other = Zeroizing::new("CedarHarbor91Lantern".to_string());
        assert!(decrypt_seed_blob(&kit.encrypted_cube_seed, &other, CUBE_ID).is_err());
        assert!(decrypt_descriptor_blob(wallet_part, &other, CUBE_ID).is_err());

        // Each part has its own salt and nonce, and a second seal reuses none.
        assert_ne!(kit.encrypted_cube_seed, wallet_part);
        assert_ne!(
            kit.encrypted_cube_seed,
            packed(Some(&vault())).encrypted_cube_seed
        );
    }

    #[test]
    fn the_file_carries_the_same_parts_connect_stores() {
        let kit = packed(Some(&vault()));
        let file = json(&kit);

        // The file's parts are the packed envelopes, byte for byte, and they
        // open with the functions the Connect restore uses.
        assert_eq!(file["encrypted_cube_seed"], kit.encrypted_cube_seed);
        assert_eq!(
            file["encrypted_wallet_descriptor"],
            kit.encrypted_wallet_descriptor.clone().unwrap()
        );
        let seed = decrypt_seed_blob(
            file["encrypted_cube_seed"].as_str().unwrap(),
            &password(),
            CUBE_ID,
        )
        .unwrap();
        assert_eq!(seed.mnemonic.phrase, PHRASE);
        decrypt_wallet_descriptor_blob(
            file["encrypted_wallet_descriptor"].as_str().unwrap(),
            &password(),
            CUBE_ID,
        )
        .unwrap();

        // A partial kit has no wallet field at all, as Connect has none.
        assert!(json(&packed(None))
            .get("encrypted_wallet_descriptor")
            .is_none());
    }

    #[test]
    fn pack_uses_the_connect_kit_cost() {
        assert_eq!(PACK_PARAMS, KdfParams::SEED);
    }

    #[test]
    fn a_wrong_password_opens_nothing() {
        let wrong = Zeroizing::new("MapleOrbit27Canyon!".to_string());
        for wallet in [None, Some(vault())] {
            let file = packed(wallet.as_ref()).to_file_bytes().unwrap();
            assert_eq!(
                unpack(&file, &wrong).unwrap_err(),
                KitFileError::BadPasswordOrCorrupt
            );
        }
    }

    #[test]
    fn a_corrupted_part_opens_nothing() {
        let kit = packed(Some(&vault()));
        for field in ["encrypted_cube_seed", "encrypted_wallet_descriptor"] {
            // One changed character inside the ciphertext.
            let mut file = json(&kit);
            let mut part = file[field].as_str().unwrap().to_string();
            let at = part.len() / 2;
            let swap = if &part[at..at + 1] == "A" { "B" } else { "A" };
            part.replace_range(at..at + 1, swap);
            file[field] = part.into();
            assert_eq!(
                unpack(&bytes(&file), &password()).unwrap_err(),
                KitFileError::BadPasswordOrCorrupt,
                "{field} with one changed character"
            );

            // A part cut short, and one that is not base64.
            for broken in ["AgE=", "not base64 at all"] {
                let mut file = json(&kit);
                file[field] = broken.into();
                assert_eq!(
                    unpack(&bytes(&file), &password()).unwrap_err(),
                    KitFileError::BadPasswordOrCorrupt,
                    "{field} = {broken:?}"
                );
            }
        }
    }

    #[test]
    fn a_file_that_is_not_a_kit_is_refused_before_the_password() {
        let other_format = {
            let mut file = json(&packed(None));
            file["format"] = "something-else".into();
            bytes(&file)
        };
        let truncated = {
            let file = packed(None).to_file_bytes().unwrap();
            file[..file.len() / 2].to_vec()
        };
        let cases: [(&str, Vec<u8>); 5] = [
            ("empty", Vec::new()),
            (
                "text",
                b"These are not the bytes you are looking for.".to_vec(),
            ),
            ("other JSON", br#"{"name":"wallet","keys":[]}"#.to_vec()),
            ("another format", other_format),
            ("cut short", truncated),
        ];
        for (what, file) in cases {
            assert_eq!(
                read_header(&file).unwrap_err(),
                KitFileError::NotAKitFile,
                "{what}"
            );
            assert_eq!(
                unpack(&file, &password()).unwrap_err(),
                KitFileError::NotAKitFile,
                "{what}"
            );
        }
        let huge = vec![b' '; MAX_KIT_FILE_BYTES + 1];
        assert_eq!(read_header(&huge).unwrap_err(), KitFileError::NotAKitFile);
    }

    #[test]
    fn an_unknown_version_is_refused_before_the_password() {
        for found in [0u64, 2, 7, u64::from(u32::MAX) + 1] {
            let mut file = json(&packed(Some(&vault())));
            file["version"] = found.into();
            // A newer format may have dropped today's fields.
            file.as_object_mut().unwrap().remove("encrypted_cube_seed");
            let file = bytes(&file);
            assert_eq!(
                read_header(&file).unwrap_err(),
                KitFileError::UnsupportedVersion { found }
            );
            assert_eq!(
                unpack(&file, &password()).unwrap_err(),
                KitFileError::UnsupportedVersion { found }
            );
        }
    }

    #[test]
    fn plain_metadata_that_disagrees_with_the_parts_is_refused() {
        let full = packed(Some(&vault()));

        // The Cube id is part of each envelope's authenticated data.
        let mut file = json(&full);
        file["cube_id"] = "4218".into();
        assert_eq!(
            unpack(&bytes(&file), &password()).unwrap_err(),
            KitFileError::BadPasswordOrCorrupt
        );

        // The network is checked against the seed part once it opens.
        let mut file = json(&full);
        file["network"] = "testnet4".into();
        assert_eq!(read_header(&bytes(&file)).unwrap().network, "testnet4");
        assert_eq!(
            unpack(&bytes(&file), &password()).unwrap_err(),
            KitFileError::Damaged
        );

        // "Includes the wallet descriptor" must match the parts present.
        let mut file = json(&full);
        file["includes_wallet_descriptor"] = false.into();
        assert_eq!(
            read_header(&bytes(&file)).unwrap_err(),
            KitFileError::Damaged
        );
        let mut file = json(&packed(None));
        file["includes_wallet_descriptor"] = true.into();
        assert_eq!(
            read_header(&bytes(&file)).unwrap_err(),
            KitFileError::Damaged
        );

        // A kit file always has a seed part.
        for empty in [serde_json::Value::Null, "".into()] {
            let mut file = json(&full);
            file["encrypted_cube_seed"] = empty;
            assert_eq!(
                read_header(&bytes(&file)).unwrap_err(),
                KitFileError::Damaged
            );
        }
        let mut file = json(&full);
        file["encrypted_wallet_descriptor"] = "".into();
        assert_eq!(
            read_header(&bytes(&file)).unwrap_err(),
            KitFileError::Damaged
        );
    }

    #[test]
    fn a_wallet_part_from_another_cube_is_refused() {
        // At seal time: the caller passed a descriptor for another Cube or
        // another network.
        for wallet in [
            vault_on("another-cube", "bitcoin"),
            vault_on(CUBE_UUID, "testnet4"),
        ] {
            let err = pack_with_params(
                &seed(),
                Some(&wallet),
                &password(),
                CUBE_ID,
                made_at(),
                TEST_PARAMS,
            )
            .unwrap_err();
            assert!(matches!(err, KitFileError::Write(_)), "{:?}", err);
        }

        // At open time: a wallet part moved in from another Cube's kit that
        // shares the password and Cube id.
        let mut theirs = seed();
        theirs.cube.uuid = "another-cube".to_string();
        let other = pack_with_params(
            &theirs,
            Some(&vault_on("another-cube", "bitcoin")),
            &password(),
            CUBE_ID,
            made_at(),
            TEST_PARAMS,
        )
        .unwrap();
        let mut file = json(&packed(Some(&vault())));
        file["encrypted_wallet_descriptor"] = other.encrypted_wallet_descriptor.unwrap().into();
        assert_eq!(
            unpack(&bytes(&file), &password()).unwrap_err(),
            KitFileError::Damaged
        );
    }

    #[test]
    fn a_kit_is_not_written_without_a_cube_id_or_with_another_seed_version() {
        let no_id = pack_with_params(&seed(), None, &password(), "", made_at(), TEST_PARAMS);
        assert!(matches!(no_id.unwrap_err(), KitFileError::Write(_)));

        let mut newer = seed();
        newer.version = BLOB_VERSION + 1;
        let err = pack_with_params(&newer, None, &password(), CUBE_ID, made_at(), TEST_PARAMS);
        assert!(matches!(err.unwrap_err(), KitFileError::Write(_)));
    }

    #[test]
    fn a_part_this_client_cannot_read_is_named_as_such() {
        // A seed part that opens but is a newer blob version.
        let mut newer = seed();
        newer.version = BLOB_VERSION + 1;
        let part = encrypt(
            &serde_json::to_vec(&newer).unwrap(),
            &password(),
            TEST_PARAMS,
            CUBE_ID,
        )
        .unwrap();
        let mut file = json(&packed(None));
        file["encrypted_cube_seed"] = part.into();
        assert!(matches!(
            unpack(&bytes(&file), &password()).unwrap_err(),
            KitFileError::UnsupportedContents(_)
        ));
    }

    #[test]
    fn errors_never_carry_the_phrase_or_the_password() {
        let file = packed(Some(&vault())).to_file_bytes().unwrap();
        let wrong = Zeroizing::new("MapleOrbit27Canyon!".to_string());
        let shown = format!(
            "{} {:?}",
            unpack(&file, &wrong).unwrap_err(),
            unpack(&file, &wrong).unwrap_err()
        );
        assert!(!shown.contains("abandon"));
        assert!(!shown.contains("MapleOrbit"));

        // Nor does the file hold the phrase, the descriptor or the password
        // in the clear.
        let text = String::from_utf8(file).unwrap();
        for secret in ["abandon", "MapleOrbit", "sortedmulti", "xpubA", "Family"] {
            assert!(!text.contains(secret), "{} is in the kit file", secret);
        }
        // The envelope error it collapses is the codec's own.
        assert_eq!(
            RecoveryError::BadPasswordOrCorrupt.to_string(),
            "recovery password is incorrect or the backup is corrupted"
        );
    }

    #[test]
    fn the_file_name_follows_the_design_and_is_safe_to_save() {
        let date = NaiveDate::from_ymd_opt(2026, 12, 2).unwrap();
        assert_eq!(
            file_name("Family Cube", date),
            "Family Cube Recovery Kit 2026-12-02.cubekit"
        );
        assert_eq!(
            file_name("  Pay/Roll: Q4 * \"ops\"  ", date),
            "Pay-Roll- Q4 - -ops- Recovery Kit 2026-12-02.cubekit"
        );
        assert_eq!(
            file_name("tab\tand\nline", date),
            "tab and line Recovery Kit 2026-12-02.cubekit"
        );
        for empty in ["", "   ", "..", "\u{0}"] {
            assert_eq!(
                file_name(empty, date),
                "Cube Recovery Kit 2026-12-02.cubekit",
                "{empty:?}"
            );
        }
        let long = file_name(&"a".repeat(400), date);
        assert_eq!(
            long.chars().count(),
            60 + " Recovery Kit 2026-12-02.cubekit".len()
        );
        assert_eq!(
            file_name("Bóveda 家族", date),
            "Bóveda 家族 Recovery Kit 2026-12-02.cubekit"
        );
    }
}
