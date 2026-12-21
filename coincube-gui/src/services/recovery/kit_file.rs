//! The Recovery Kit file (`.cubekit`).
//!
//! A kit file holds a Recovery Kit's two encrypted parts, the seed and, when
//! the Cube has one, the wallet descriptor, so a user can keep the kit offline
//! and restore without Connect. Each part is the same base64 envelope
//! ([`super::envelope`]) that Connect stores in `encrypted_cube_seed` and
//! `encrypted_wallet_descriptor`, so one [`pack`] call can feed both the file
//! and a Connect upload ([`PackedKit::connect_parts`]).
//!
//! ```text
//! {
//!   "format": "coincube-recovery-kit",
//!   "version": 1,
//!   "cube_id": "<the id both parts are bound to>",
//!   "network": "<the Connect network name the seed part records>",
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
//!
//! - `cube_id` is part of each envelope's authenticated data. Only version 2
//!   envelopes bind it, so a kit file holds nothing older.
//! - [`unpack`] checks `network` against the seed part once the password has
//!   opened it, and a wallet part against the seed part's Cube and network.
//! - `includes_wallet_descriptor` must match whether the wallet part is
//!   present. That is all it can mean: see the limits below.
//! - `created_at` is never authenticated. It stays a claim, good for showing
//!   and nothing else.
//!
//! Limits of the format, none of which hands anything to someone without the
//! password:
//!
//! - A Full kit can be cut down to a Partial one by removing the wallet part
//!   and clearing the flag. It then opens as a Partial kit. The envelopes do
//!   not record that a second part existed.
//! - Two kits made for the same Cube under the same password cannot be told
//!   apart: a seed part from one and a wallet part from the other open
//!   together. Both belong to the same Cube.
//! - A kit sealed to a local Cube id ([`KitCubeId::Local`]) carries that id
//!   in plain text, since the reader needs it to open the parts.
//!
//! For callers: check a file's size against [`MAX_KIT_FILE_BYTES`] before
//! reading it into memory, and run [`pack`] and [`unpack`] off the UI thread,
//! since each part costs one Argon2id derivation.
//!
//! This module is UI-free and network-free, and it never logs.

use base64::Engine;
use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::envelope::{encrypt, KdfParams, ENVELOPE_VERSION_V2, KDF_ID_ARGON2ID_V1};
use super::imported::IMPORTED_BLOB_VERSION;
use super::plaintext::{SeedBlob, BLOB_VERSION};
use super::restore::{
    decrypt_seed_blob, decrypt_wallet_descriptor_blob, parse_wallet_descriptor_blob,
    RecoveredWalletBlob, RestoreError,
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
/// for Connect. A part that asks for more than this is refused unopened.
const PACK_PARAMS: KdfParams = KdfParams::SEED;

/// One of a kit's two encrypted parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KitPart {
    Seed,
    WalletDescriptor,
}

/// Why a kit file could not be written or read. No variant carries anything
/// a kit protects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KitFileError {
    /// The bytes are not a Recovery Kit file at all.
    NotAKitFile,
    /// A kit file in a format this client does not read, usually a newer one.
    UnsupportedVersion { found: u64 },
    /// The file names itself a kit but its fields are missing, malformed or
    /// disagree with what decrypted.
    Damaged,
    /// A part did not decrypt: the password is wrong or the file was changed.
    /// The two are not told apart, by design (see [`super::RecoveryError`]).
    BadPasswordOrCorrupt,
    /// A part decrypted but holds contents this client does not read, such as
    /// a newer blob version.
    UnsupportedContents(KitPart),
    /// The kit could not be written.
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
            Self::UnsupportedContents(KitPart::Seed) => write!(
                f,
                "the Recovery Kit's seed part is in a form this client does not read"
            ),
            Self::UnsupportedContents(KitPart::WalletDescriptor) => write!(
                f,
                "the Recovery Kit's wallet descriptor part is in a form this client does not read"
            ),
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

/// The id a kit's parts are bound to.
///
/// Connect opens a kit with the Cube's Connect id, so only parts sealed to
/// that id can ever be restored from Connect. A Cube that Connect has never
/// seen is sealed to its local id, and its kit lives in a file alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KitCubeId<'a> {
    /// The Cube's id on Connect.
    Connect(u64),
    /// The Cube's local id, for a Cube not registered with Connect.
    Local(&'a str),
}

/// A kit file's plain metadata. Read it with [`read_header`] before asking
/// for the password. Treat every field as a claim until [`unpack`] succeeds,
/// and `created_at` as a claim even then.
#[derive(Clone, PartialEq, Eq)]
pub struct KitFileHeader {
    /// The file format version.
    pub version: u32,
    /// The id both parts are bound to: the Connect Cube id for a Cube that
    /// has one, otherwise the Cube's local id.
    pub cube_id: String,
    /// The Connect network name, as the seed part records it.
    pub network: String,
    /// When the kit was made, RFC 3339. [`pack`] writes it in UTC.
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

// The Cube id is redacted, as the blob types redact theirs.
impl std::fmt::Debug for KitFileHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KitFileHeader")
            .field("version", &self.version)
            .field("cube_id", &"<redacted>")
            .field("network", &self.network)
            .field("created_at", &self.created_at)
            .field(
                "includes_wallet_descriptor",
                &self.includes_wallet_descriptor,
            )
            .finish()
    }
}

/// A freshly sealed kit: both parts encrypted under one password in one call.
///
/// Only [`pack`] makes one, and nothing can change it afterwards, so a kit
/// file and a Connect upload written from it always hold parts from the same
/// seal.
#[derive(Clone)]
pub struct PackedKit {
    header: KitFileHeader,
    connect_cube_id: Option<u64>,
    encrypted_cube_seed: String,
    encrypted_wallet_descriptor: Option<String>,
}

/// A sealed kit's two parts as Connect stores them, with the Cube id Connect
/// will open them with. Only [`PackedKit::connect_parts`] makes one.
#[derive(Clone, Copy)]
pub struct ConnectKitParts<'a> {
    cube_id: u64,
    encrypted_cube_seed: &'a str,
    encrypted_wallet_descriptor: Option<&'a str>,
}

impl<'a> ConnectKitParts<'a> {
    /// The Connect Cube id both parts are bound to.
    pub fn cube_id(&self) -> u64 {
        self.cube_id
    }

    pub fn encrypted_cube_seed(&self) -> &'a str {
        self.encrypted_cube_seed
    }

    pub fn encrypted_wallet_descriptor(&self) -> Option<&'a str> {
        self.encrypted_wallet_descriptor
    }
}

// Redacted like `PackedKit`: no ciphertext and no Cube id.
impl std::fmt::Debug for ConnectKitParts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectKitParts")
            .field(
                "includes_wallet_descriptor",
                &self.encrypted_wallet_descriptor.is_some(),
            )
            .finish()
    }
}

impl PackedKit {
    /// The plain metadata the kit file will carry.
    pub fn header(&self) -> &KitFileHeader {
        &self.header
    }

    pub fn completeness(&self) -> KitCompleteness {
        self.header.completeness()
    }

    /// The parts to upload to Connect, or `None` for a kit sealed to a local
    /// Cube id: Connect could never open that one.
    pub fn connect_parts(&self) -> Option<ConnectKitParts<'_>> {
        self.connect_cube_id.map(|cube_id| ConnectKitParts {
            cube_id,
            encrypted_cube_seed: &self.encrypted_cube_seed,
            encrypted_wallet_descriptor: self.encrypted_wallet_descriptor.as_deref(),
        })
    }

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

// The ciphertext is left out: it is long, and it is the kit.
impl std::fmt::Debug for PackedKit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackedKit")
            .field("header", &self.header)
            .field("for_connect", &self.connect_cube_id.is_some())
            .finish()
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
/// Pass [`KitCubeId::Connect`] for a Cube registered with Connect, so the
/// same parts can be uploaded there, and [`KitCubeId::Local`] otherwise.
pub fn pack(
    seed: &SeedBlob,
    wallet: Option<&RecoveredWalletBlob>,
    password: &Zeroizing<String>,
    cube_id: KitCubeId<'_>,
    created_at: DateTime<Utc>,
) -> Result<PackedKit, KitFileError> {
    pack_with_params(seed, wallet, password, cube_id, created_at, PACK_PARAMS)
}

fn validate_wallet_for_pack(
    wallet: &RecoveredWalletBlob,
    seed: &SeedBlob,
) -> Result<(), KitFileError> {
    let (version, expected) = match wallet {
        RecoveredWalletBlob::Vault(blob) => (blob.version, BLOB_VERSION),
        RecoveredWalletBlob::Imported(blob) => (blob.version, IMPORTED_BLOB_VERSION),
    };
    if version != expected {
        return Err(KitFileError::Write(format!(
            "wallet descriptor blob version {version} is not the version this client writes"
        )));
    }
    let cube = wallet_cube(wallet);
    if cube.0 != seed.cube.uuid || cube.1 != seed.cube.network {
        return Err(KitFileError::Write(
            "the wallet descriptor belongs to another Cube or network".to_string(),
        ));
    }
    Ok(())
}

fn pack_with_params(
    seed: &SeedBlob,
    wallet: Option<&RecoveredWalletBlob>,
    password: &Zeroizing<String>,
    cube_id: KitCubeId<'_>,
    created_at: DateTime<Utc>,
    params: KdfParams,
) -> Result<PackedKit, KitFileError> {
    let (bound_to, connect_cube_id) = match cube_id {
        KitCubeId::Connect(id) => (id.to_string(), Some(id)),
        KitCubeId::Local(id) => {
            // A local id made of digits alone would read as a Connect id.
            if id.is_empty() || id.bytes().all(|b| b.is_ascii_digit()) {
                return Err(KitFileError::Write(
                    "the Cube's local id is empty or reads as a Connect id".to_string(),
                ));
            }
            (id.to_string(), None)
        }
    };
    if seed.version != BLOB_VERSION {
        return Err(KitFileError::Write(format!(
            "seed blob version {} is not the version this client writes",
            seed.version
        )));
    }
    if let Some(wallet) = wallet {
        validate_wallet_for_pack(wallet, seed)?;
    }

    // The serialized seed blob is a second copy of the phrase, so it is wiped
    // on drop like the blob itself.
    let seed_bytes: Zeroizing<Vec<u8>> = Zeroizing::new(
        serde_json::to_vec(seed)
            .map_err(|e| KitFileError::Write(format!("serialize seed: {e}")))?,
    );
    let encrypted_cube_seed = encrypt(&seed_bytes, password, params, &bound_to)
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
            // The reader validates a wallet part once it opens. Refuse here
            // what it would refuse there.
            if parse_wallet_descriptor_blob(&bytes).is_err() {
                return Err(KitFileError::Write(
                    "the wallet descriptor is not one a kit can hold".to_string(),
                ));
            }
            Some(
                encrypt(&bytes, password, params, &bound_to)
                    .map_err(|e| KitFileError::Write(format!("encrypt descriptor: {e}")))?,
            )
        }
    };

    let packed = PackedKit {
        header: KitFileHeader {
            version: KIT_FILE_VERSION,
            cube_id: bound_to,
            network: seed.cube.network.clone(),
            created_at: created_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            includes_wallet_descriptor: encrypted_wallet_descriptor.is_some(),
        },
        connect_cube_id,
        encrypted_cube_seed,
        encrypted_wallet_descriptor,
    };
    // A kit whose file this client would refuse is not handed out: too large,
    // or with plain metadata the reader rejects.
    if parse(&packed.to_file_bytes()?).is_err() {
        return Err(KitFileError::Write(
            "the kit would not read back as a kit file".to_string(),
        ));
    }
    Ok(packed)
}

/// Reads a kit file's plain metadata without the password.
///
/// Refuses bytes that are not a kit file, a kit in a format this client does
/// not read, and a kit whose fields or parts are malformed. The caller
/// compares [`KitFileHeader::network`] with the network it is restoring on.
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
        .map_err(|e| open_error(e, KitPart::Seed))?;
    let wallet = match &file.encrypted_wallet_descriptor {
        None => None,
        Some(part) => Some(
            decrypt_wallet_descriptor_blob(part, password, &file.cube_id)
                .map_err(|e| open_error(e, KitPart::WalletDescriptor))?,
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
/// Characters a file system refuses are replaced and the Cube's name is cut
/// to fit, so the whole name is safe on macOS, Windows and Linux.
pub fn file_name(cube_name: &str, date: NaiveDate) -> String {
    // File systems cap a name at 255 bytes. The rest of the name is 32.
    const MAX_NAME_BYTES: usize = 120;
    let cleaned: String = cube_name
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '-',
            c if c.is_control() => ' ',
            // Characters that reorder or hide the text around them. The
            // joiners U+200C and U+200D stay: emoji and several scripts
            // spell with them.
            '\u{00AD}' | '\u{061C}' | '\u{200B}' | '\u{200E}' | '\u{200F}' | '\u{FEFF}' => ' ',
            '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' => ' ',
            c => c,
        })
        .collect();
    let cleaned = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut name = String::new();
    for c in cleaned.trim_matches(['.', ' ']).chars() {
        if name.len() + c.len_utf8() > MAX_NAME_BYTES {
            break;
        }
        name.push(c);
    }
    let name = name.trim_end_matches(['.', ' ']);
    let name = if name.is_empty() { "Cube" } else { name };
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
        || DateTime::parse_from_rfc3339(&file.created_at).is_err()
        || file.includes_wallet_descriptor != file.encrypted_wallet_descriptor.is_some()
    {
        return Err(KitFileError::Damaged);
    }
    check_part(&file.encrypted_cube_seed)?;
    if let Some(part) = &file.encrypted_wallet_descriptor {
        check_part(part)?;
    }
    Ok(file)
}

/// Refuses a part that cannot be a kit envelope, before any key is derived
/// for it.
///
/// A kit file holds version 2 envelopes only: an older envelope is not bound
/// to a Cube id, so the file's `cube_id` would go unchecked. A part may ask
/// for less key-derivation work than [`pack`] spends but never more, so a
/// hostile file cannot cost more than a real one.
fn check_part(part_b64: &str) -> Result<(), KitFileError> {
    // header (8) + salt (16) + nonce (12) + tag (16): an envelope of nothing.
    const MIN_ENVELOPE_BYTES: usize = 52;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(part_b64)
        .map_err(|_| KitFileError::Damaged)?;
    // version, kdf id, memory (u32, big-endian), time cost, parallelism.
    if raw.len() < MIN_ENVELOPE_BYTES
        || raw[0] != ENVELOPE_VERSION_V2
        || raw[1] != KDF_ID_ARGON2ID_V1
    {
        return Err(KitFileError::Damaged);
    }
    let memory_kib = u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]);
    let (t_cost, p_cost) = (raw[6], raw[7]);
    if memory_kib == 0
        || memory_kib > PACK_PARAMS.memory_kib
        || t_cost == 0
        || t_cost > PACK_PARAMS.t_cost
        || p_cost == 0
        || p_cost > PACK_PARAMS.p_cost
    {
        return Err(KitFileError::Damaged);
    }
    Ok(())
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
/// two are reported as one. A part that opened and then failed to parse is
/// reported by name only: the parser's own message can quote what it read,
/// and what it read is the kit.
fn open_error(e: RestoreError, part: KitPart) -> KitFileError {
    match e {
        RestoreError::BlobParse(_) => KitFileError::UnsupportedContents(part),
        _ => KitFileError::BadPasswordOrCorrupt,
    }
}

/// Offline fixtures shared by the file and phrase-plus-descriptor restore proofs.
#[cfg(test)]
pub(crate) mod vault_round_trip_fixtures {
    use std::str::FromStr;

    use coincube_core::{
        bip39::Mnemonic,
        descriptors::{CoincubeDescriptor, CoincubePolicy, PathInfo},
        miniscript::{
            bitcoin::{bip32::DerivationPath, secp256k1::Secp256k1, Network},
            descriptor::DescriptorPublicKey,
        },
        signer::MasterSigner,
    };

    // Public BIP39 zero-entropy test vector. Never use these keys for funds.
    pub(crate) const PHRASE: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    pub(crate) const TIMELOCK: u16 = 144;

    fn key(entropy: u8, account: u32) -> DescriptorPublicKey {
        let secp = Secp256k1::new();
        let mnemonic = Mnemonic::from_entropy(&[entropy; 16]).unwrap();
        let signer = MasterSigner::from_mnemonic(Network::Signet, mnemonic).unwrap();
        let path = DerivationPath::from_str(&format!("m/48'/1'/{}'/2'", account)).unwrap();
        DescriptorPublicKey::from_str(&format!(
            "[{}/{}]{}/<0;1>/*",
            signer.fingerprint(&secp),
            path,
            signer.xpub_at(&path, &secp),
        ))
        .unwrap()
    }

    pub(crate) fn single_key_vault() -> CoincubeDescriptor {
        // One signer, with distinct account keys for primary and recovery paths.
        CoincubeDescriptor::new(
            CoincubePolicy::new_legacy(
                PathInfo::Single(key(0, 0)),
                [(TIMELOCK, PathInfo::Single(key(0, 1)))].into(),
            )
            .unwrap(),
        )
    }

    pub(crate) fn two_of_three_timelocked_vault() -> CoincubeDescriptor {
        CoincubeDescriptor::new(
            CoincubePolicy::new_legacy(
                PathInfo::Multi(2, vec![key(0, 0), key(1, 0), key(2, 0)]),
                [(TIMELOCK, PathInfo::Single(key(2, 1)))].into(),
            )
            .unwrap(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::vault_round_trip_fixtures::{
        single_key_vault, two_of_three_timelocked_vault, PHRASE, TIMELOCK,
    };
    use super::*;
    use std::str::FromStr;

    use crate::services::recovery::decrypt_descriptor_blob;
    use crate::services::recovery::plaintext::{
        DescriptorBlob, DescriptorBlobCube, DescriptorBlobSigner, DescriptorBlobVault,
        SeedBlobCube, SeedBlobMnemonic,
    };
    use coincube_core::{
        descriptors::{CoincubeDescriptor, PathInfo},
        miniscript::bitcoin::{secp256k1::Secp256k1, Network},
    };

    // Cheap Argon2id cost so the suite stays fast. `pack` itself seals with
    // `KdfParams::SEED`; `pack_seals_at_the_connect_kit_cost` runs it for real.
    const TEST_PARAMS: KdfParams = KdfParams {
        memory_kib: 512,
        t_cost: 1,
        p_cost: 1,
    };
    const CONNECT_ID: u64 = 4217;
    /// What an envelope sealed for `CONNECT_ID` is bound to.
    const BOUND_TO: &str = "4217";
    const CUBE_UUID: &str = "0e2b7d0a-3f5c-4a67-9d1e-2b6c8f4a1d33";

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
                network: "mainnet".to_string(),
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
        vault_on(CUBE_UUID, "mainnet")
    }

    fn packed_for(cube_id: KitCubeId<'_>, wallet: Option<&RecoveredWalletBlob>) -> PackedKit {
        pack_with_params(
            &seed(),
            wallet,
            &password(),
            cube_id,
            made_at(),
            TEST_PARAMS,
        )
        .unwrap()
    }

    fn packed(wallet: Option<&RecoveredWalletBlob>) -> PackedKit {
        packed_for(KitCubeId::Connect(CONNECT_ID), wallet)
    }

    /// The file as JSON, for tests that change one field.
    fn json(kit: &PackedKit) -> serde_json::Value {
        serde_json::from_slice(&kit.to_file_bytes().unwrap()).unwrap()
    }

    fn bytes(value: &serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    /// A part's envelope bytes with one of them set. The caller picks a value
    /// the byte does not already hold.
    fn with_byte(part: &str, at: usize, value: u8) -> String {
        let engine = base64::engine::general_purpose::STANDARD;
        let mut raw = engine.decode(part).unwrap();
        assert_ne!(raw[at], value, "byte {} already holds {:#04x}", at, value);
        raw[at] = value;
        engine.encode(raw)
    }

    /// A part's envelope bytes with every bit of one byte flipped, so the
    /// byte always changes whatever it held.
    fn with_flipped_byte(part: &str, at: usize) -> String {
        let engine = base64::engine::general_purpose::STANDARD;
        let mut raw = engine.decode(part).unwrap();
        raw[at] ^= 0xFF;
        engine.encode(raw)
    }

    #[test]
    fn a_partial_kit_round_trips() {
        let file = packed(None).to_file_bytes().unwrap();

        let header = read_header(&file).unwrap();
        assert_eq!(header.version, KIT_FILE_VERSION);
        assert_eq!(header.cube_id, BOUND_TO);
        assert_eq!(header.network, "mainnet");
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
        let kit = packed(Some(&vault()));
        assert_eq!(kit.completeness(), KitCompleteness::Full);
        let file = kit.to_file_bytes().unwrap();

        let header = read_header(&file).unwrap();
        assert_eq!(&header, kit.header());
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

    fn vault_kit_round_trip(descriptor: &CoincubeDescriptor) -> CoincubeDescriptor {
        let mut seed = seed();
        seed.cube.network = "signet".to_string();
        let wallet = RecoveredWalletBlob::Vault(DescriptorBlob {
            version: BLOB_VERSION,
            cube: DescriptorBlobCube {
                uuid: CUBE_UUID.to_string(),
                network: "signet".to_string(),
            },
            vault: DescriptorBlobVault {
                name: "Synthetic Vault".to_string(),
                descriptor: descriptor.to_string(),
                change_descriptor: None,
                signers: Vec::new(),
                birthday: None,
            },
        });
        let file = pack_with_params(
            &seed,
            Some(&wallet),
            &password(),
            KitCubeId::Local(CUBE_UUID),
            made_at(),
            TEST_PARAMS,
        )
        .unwrap()
        .to_file_bytes()
        .unwrap();

        let restored = unpack(&file, &password()).unwrap();
        assert_eq!(restored.completeness(), KitCompleteness::Full);
        assert_eq!(restored.seed.mnemonic.phrase, PHRASE);
        let blob = match restored.wallet.unwrap() {
            RecoveredWalletBlob::Vault(blob) => blob,
            RecoveredWalletBlob::Imported(_) => panic!("expected a Vault"),
        };
        assert_eq!(blob.vault.descriptor, descriptor.to_string());
        let recovered = CoincubeDescriptor::from_str(&blob.vault.descriptor).unwrap();
        assert_eq!(&recovered, descriptor);
        let secp = Secp256k1::verification_only();
        assert_eq!(
            recovered
                .receive_descriptor()
                .derive(0.into(), &secp)
                .address(Network::Signet),
            descriptor
                .receive_descriptor()
                .derive(0.into(), &secp)
                .address(Network::Signet),
        );
        recovered
    }

    #[test]
    fn single_key_vault_kit_round_trips() {
        let original = single_key_vault();
        let recovered = vault_kit_round_trip(&original);
        assert!(matches!(
            recovered.policy().primary_path(),
            PathInfo::Single(_)
        ));
    }

    #[test]
    fn two_of_three_timelocked_vault_kit_round_trips() {
        let original = two_of_three_timelocked_vault();
        let recovered = vault_kit_round_trip(&original);
        assert!(matches!(
            recovered.policy().primary_path(),
            PathInfo::Multi(2, keys) if keys.len() == 3
        ));
        assert_eq!(recovered.first_timelock_value(), TIMELOCK);
        assert_eq!(
            recovered.policy().recovery_paths(),
            original.policy().recovery_paths()
        );
    }

    #[test]
    fn both_parts_are_sealed_under_the_one_password_in_one_call() {
        let kit = packed(Some(&vault()));
        let parts = kit.connect_parts().unwrap();
        let wallet_part = parts.encrypted_wallet_descriptor().unwrap();

        // Each part opens with the password alone, and neither opens with
        // another one.
        decrypt_seed_blob(parts.encrypted_cube_seed(), &password(), BOUND_TO).unwrap();
        decrypt_descriptor_blob(wallet_part, &password(), BOUND_TO).unwrap();
        let other = Zeroizing::new("CedarHarbor91Lantern".to_string());
        assert!(decrypt_seed_blob(parts.encrypted_cube_seed(), &other, BOUND_TO).is_err());
        assert!(decrypt_descriptor_blob(wallet_part, &other, BOUND_TO).is_err());

        // Each part has its own salt and nonce, and a second seal reuses none.
        assert_ne!(parts.encrypted_cube_seed(), wallet_part);
        assert_ne!(
            parts.encrypted_cube_seed(),
            packed(Some(&vault()))
                .connect_parts()
                .unwrap()
                .encrypted_cube_seed()
        );
    }

    #[test]
    fn the_file_carries_the_same_parts_connect_stores() {
        let kit = packed(Some(&vault()));
        let parts = kit.connect_parts().unwrap();
        let file = json(&kit);

        // The file's parts are the sealed envelopes, byte for byte, bound to
        // the Connect Cube id, and they open with the functions the Connect
        // restore uses.
        assert_eq!(parts.cube_id(), CONNECT_ID);
        assert_eq!(file["cube_id"], BOUND_TO);
        assert_eq!(file["encrypted_cube_seed"], parts.encrypted_cube_seed());
        assert_eq!(
            file["encrypted_wallet_descriptor"],
            parts.encrypted_wallet_descriptor().unwrap()
        );
        let seed = decrypt_seed_blob(
            file["encrypted_cube_seed"].as_str().unwrap(),
            &password(),
            &CONNECT_ID.to_string(),
        )
        .unwrap();
        assert_eq!(seed.mnemonic.phrase, PHRASE);
        decrypt_wallet_descriptor_blob(
            file["encrypted_wallet_descriptor"].as_str().unwrap(),
            &password(),
            &CONNECT_ID.to_string(),
        )
        .unwrap();

        // A partial kit has no wallet field at all, as Connect has none.
        let partial = packed(None);
        assert!(json(&partial).get("encrypted_wallet_descriptor").is_none());
        assert!(partial
            .connect_parts()
            .unwrap()
            .encrypted_wallet_descriptor()
            .is_none());
    }

    #[test]
    fn a_kit_sealed_to_a_local_id_is_for_a_file_alone() {
        let kit = packed_for(KitCubeId::Local(CUBE_UUID), Some(&vault()));

        // Connect opens a kit with the Connect Cube id, so these parts are
        // never offered for upload.
        assert!(kit.connect_parts().is_none());
        assert_eq!(kit.header().cube_id, CUBE_UUID);

        let opened = unpack(&kit.to_file_bytes().unwrap(), &password()).unwrap();
        assert_eq!(opened.seed.mnemonic.phrase, PHRASE);
        assert_eq!(opened.completeness(), KitCompleteness::Full);

        // A local id that reads as a Connect id, or none at all, is refused.
        for id in ["", "4217", "0"] {
            let err = pack_with_params(
                &seed(),
                None,
                &password(),
                KitCubeId::Local(id),
                made_at(),
                TEST_PARAMS,
            )
            .unwrap_err();
            assert!(matches!(err, KitFileError::Write(_)), "{:?}", id);
        }
    }

    #[test]
    fn pack_seals_at_the_connect_kit_cost() {
        // The one test that runs `pack` itself, at the real Argon2id cost.
        let kit = pack(
            &seed(),
            None,
            &password(),
            KitCubeId::Connect(CONNECT_ID),
            made_at(),
        )
        .unwrap();
        let raw = base64::engine::general_purpose::STANDARD
            .decode(kit.connect_parts().unwrap().encrypted_cube_seed())
            .unwrap();
        assert_eq!(raw[0], ENVELOPE_VERSION_V2);
        assert_eq!(raw[1], KDF_ID_ARGON2ID_V1);
        assert_eq!(
            u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]),
            KdfParams::SEED.memory_kib
        );
        assert_eq!(raw[6], KdfParams::SEED.t_cost);
        assert_eq!(raw[7], KdfParams::SEED.p_cost);

        let opened = unpack(&kit.to_file_bytes().unwrap(), &password()).unwrap();
        assert_eq!(opened.seed.mnemonic.phrase, PHRASE);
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
            // One changed byte in the ciphertext: the file still reads as a
            // kit, and the part does not open.
            let mut file = json(&kit);
            let part = file[field].as_str().unwrap().to_string();
            let last = base64::engine::general_purpose::STANDARD
                .decode(&part)
                .unwrap()
                .len()
                - 1;
            for at in [40, last] {
                file[field] = with_flipped_byte(&part, at).into();
                assert!(read_header(&bytes(&file)).is_ok());
                assert_eq!(
                    unpack(&bytes(&file), &password()).unwrap_err(),
                    KitFileError::BadPasswordOrCorrupt,
                    "{} with byte {} changed",
                    field,
                    at
                );
            }

            // A part cut short (to two bytes, and to its header, salt and
            // nonce with no ciphertext), and one that is not base64, are
            // caught before the password is asked for.
            let no_ciphertext = {
                let engine = base64::engine::general_purpose::STANDARD;
                engine.encode(&engine.decode(&part).unwrap()[..51])
            };
            for broken in ["AgE=", no_ciphertext.as_str(), "not base64 at all"] {
                let mut file = json(&kit);
                file[field] = broken.into();
                assert_eq!(
                    read_header(&bytes(&file)).unwrap_err(),
                    KitFileError::Damaged,
                    "{} = {:?}",
                    field,
                    broken
                );
                assert_eq!(
                    unpack(&bytes(&file), &password()).unwrap_err(),
                    KitFileError::Damaged
                );
            }
        }
    }

    #[test]
    fn a_part_that_is_not_an_envelope_this_client_writes_is_refused_unopened() {
        let kit = packed(Some(&vault()));
        let seed_part = kit
            .connect_parts()
            .unwrap()
            .encrypted_cube_seed()
            .to_string();
        // [byte, value]: an older envelope version (not bound to a Cube id),
        // an unknown KDF, more memory, time or lanes than `pack` spends, and
        // none of one of them.
        let cases: [(&str, Vec<(usize, u8)>); 8] = [
            ("envelope version 1", vec![(0, 0x01)]),
            ("unknown KDF", vec![(1, 0x02)]),
            // 0x00040001 KiB: one more than `KdfParams::SEED`.
            ("more memory", vec![(3, 0x04), (4, 0x00), (5, 0x01)]),
            ("no memory", vec![(4, 0x00)]),
            ("more passes", vec![(6, KdfParams::SEED.t_cost + 1)]),
            ("no passes", vec![(6, 0)]),
            ("more lanes", vec![(7, KdfParams::SEED.p_cost + 1)]),
            ("no lanes", vec![(7, 0)]),
        ];
        assert_eq!(KdfParams::SEED.memory_kib, 0x0004_0000);
        assert_eq!(TEST_PARAMS.memory_kib, 0x0000_0200);
        for (what, changes) in cases {
            let mut part = seed_part.clone();
            for (at, value) in changes {
                part = with_byte(&part, at, value);
            }
            let mut file = json(&kit);
            file["encrypted_cube_seed"] = part.into();
            assert_eq!(
                read_header(&bytes(&file)).unwrap_err(),
                KitFileError::Damaged,
                "{}",
                what
            );
            assert_eq!(
                unpack(&bytes(&file), &password()).unwrap_err(),
                KitFileError::Damaged,
                "{}",
                what
            );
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
                "{}",
                what
            );
            assert_eq!(
                unpack(&file, &password()).unwrap_err(),
                KitFileError::NotAKitFile,
                "{}",
                what
            );
        }
    }

    #[test]
    fn a_file_over_the_size_cap_is_refused_unparsed() {
        // A real kit padded with trailing whitespace is still valid JSON, so
        // only the cap can refuse it.
        let mut file = packed(Some(&vault())).to_file_bytes().unwrap();
        file.resize(MAX_KIT_FILE_BYTES, b' ');
        assert!(read_header(&file).is_ok());
        assert!(unpack(&file, &password()).is_ok());

        file.push(b' ');
        assert_eq!(read_header(&file).unwrap_err(), KitFileError::NotAKitFile);
        assert_eq!(
            unpack(&file, &password()).unwrap_err(),
            KitFileError::NotAKitFile
        );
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

        // A kit file always has a seed part, an id, a network and a date.
        for (field, broken) in [
            ("encrypted_cube_seed", serde_json::Value::Null),
            ("encrypted_cube_seed", "".into()),
            ("encrypted_wallet_descriptor", "".into()),
            ("cube_id", "".into()),
            ("network", "".into()),
            ("created_at", "".into()),
            ("created_at", "yesterday".into()),
        ] {
            let mut file = json(&full);
            file[field] = broken.clone();
            assert_eq!(
                read_header(&bytes(&file)).unwrap_err(),
                KitFileError::Damaged,
                "{} = {}",
                field,
                broken
            );
        }
    }

    #[test]
    fn a_wallet_part_from_another_cube_is_refused() {
        // At seal time: the caller passed a descriptor for another Cube or
        // another network.
        for wallet in [
            vault_on("another-cube", "mainnet"),
            vault_on(CUBE_UUID, "testnet4"),
        ] {
            let err = pack_with_params(
                &seed(),
                Some(&wallet),
                &password(),
                KitCubeId::Connect(CONNECT_ID),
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
            Some(&vault_on("another-cube", "mainnet")),
            &password(),
            KitCubeId::Connect(CONNECT_ID),
            made_at(),
            TEST_PARAMS,
        )
        .unwrap();
        let mut file = json(&packed(Some(&vault())));
        file["encrypted_wallet_descriptor"] = other
            .connect_parts()
            .unwrap()
            .encrypted_wallet_descriptor()
            .unwrap()
            .into();
        assert_eq!(
            unpack(&bytes(&file), &password()).unwrap_err(),
            KitFileError::Damaged
        );

        // The same Cube, another network.
        let mut elsewhere = seed();
        elsewhere.cube.network = "testnet4".to_string();
        let other = pack_with_params(
            &elsewhere,
            Some(&vault_on(CUBE_UUID, "testnet4")),
            &password(),
            KitCubeId::Connect(CONNECT_ID),
            made_at(),
            TEST_PARAMS,
        )
        .unwrap();
        let mut file = json(&packed(Some(&vault())));
        file["encrypted_wallet_descriptor"] = other
            .connect_parts()
            .unwrap()
            .encrypted_wallet_descriptor()
            .unwrap()
            .into();
        assert_eq!(
            unpack(&bytes(&file), &password()).unwrap_err(),
            KitFileError::Damaged
        );
    }

    #[test]
    fn a_kit_this_client_would_not_read_back_is_not_handed_out() {
        let refused = |seed: &SeedBlob, wallet: Option<&RecoveredWalletBlob>, when| {
            let err = pack_with_params(
                seed,
                wallet,
                &password(),
                KitCubeId::Connect(CONNECT_ID),
                when,
                TEST_PARAMS,
            )
            .unwrap_err();
            assert!(matches!(err, KitFileError::Write(_)), "{:?}", err);
        };

        // No network to name in the header.
        let mut nowhere = seed();
        nowhere.cube.network = String::new();
        refused(&nowhere, None, made_at());

        // A wallet part that would push the file past the size cap.
        let huge = match vault() {
            RecoveredWalletBlob::Vault(mut blob) => {
                blob.vault.descriptor = "x".repeat(MAX_KIT_FILE_BYTES);
                RecoveredWalletBlob::Vault(blob)
            }
            other => other,
        };
        refused(&seed(), Some(&huge), made_at());
    }

    #[test]
    fn a_kit_is_not_written_from_blobs_of_another_version() {
        let mut newer = seed();
        newer.version = BLOB_VERSION + 1;
        let err = pack_with_params(
            &newer,
            None,
            &password(),
            KitCubeId::Connect(CONNECT_ID),
            made_at(),
            TEST_PARAMS,
        );
        assert!(matches!(err.unwrap_err(), KitFileError::Write(_)));

        let newer_vault = match vault() {
            RecoveredWalletBlob::Vault(mut blob) => {
                blob.version = BLOB_VERSION + 1;
                RecoveredWalletBlob::Vault(blob)
            }
            other => other,
        };
        let err = pack_with_params(
            &seed(),
            Some(&newer_vault),
            &password(),
            KitCubeId::Connect(CONNECT_ID),
            made_at(),
            TEST_PARAMS,
        );
        assert!(matches!(err.unwrap_err(), KitFileError::Write(_)));
    }

    #[test]
    fn a_part_this_client_cannot_read_is_named_without_quoting_it() {
        let seal = |plaintext: &serde_json::Value| {
            encrypt(
                &serde_json::to_vec(plaintext).unwrap(),
                &password(),
                TEST_PARAMS,
                BOUND_TO,
            )
            .unwrap()
        };

        // A seed part that opens but is a newer blob version.
        let mut newer = seed();
        newer.version = BLOB_VERSION + 1;
        let mut file = json(&packed(None));
        file["encrypted_cube_seed"] = seal(&serde_json::to_value(&newer).unwrap()).into();
        assert_eq!(
            unpack(&bytes(&file), &password()).unwrap_err(),
            KitFileError::UnsupportedContents(KitPart::Seed)
        );

        // A seed part in a later shape, where the phrase sits where this
        // client expects a struct. The JSON parser's own message quotes the
        // value it tripped on; the error handed back must not.
        let reshaped = serde_json::json!({
            "version": BLOB_VERSION,
            "cube": {"uuid": CUBE_UUID, "name": "Family Cube", "network": "mainnet",
                     "created_at": "2026-11-30T09:00:00Z"},
            "mnemonic": PHRASE,
        });
        let mut file = json(&packed(None));
        file["encrypted_cube_seed"] = seal(&reshaped).into();
        let err = unpack(&bytes(&file), &password()).unwrap_err();
        assert_eq!(err, KitFileError::UnsupportedContents(KitPart::Seed));
        let shown = format!("{} {:?}", err, err);
        assert!(!shown.contains("abandon"), "{}", shown);

        // A wallet part in a version this client does not read.
        let mut file = json(&packed(Some(&vault())));
        file["encrypted_wallet_descriptor"] =
            seal(&serde_json::json!({"version": 9, "descriptor": "wsh(secret)"})).into();
        let err = unpack(&bytes(&file), &password()).unwrap_err();
        assert_eq!(
            err,
            KitFileError::UnsupportedContents(KitPart::WalletDescriptor)
        );
        assert!(!format!("{} {:?}", err, err).contains("secret"));
    }

    #[test]
    fn nothing_a_kit_protects_is_shown_or_written_in_the_clear() {
        let kit = packed(Some(&vault()));
        let file = kit.to_file_bytes().unwrap();

        // Not in an error.
        let wrong = Zeroizing::new("MapleOrbit27Canyon!".to_string());
        let err = unpack(&file, &wrong).unwrap_err();
        let shown = format!("{} {:?}", err, err);
        assert!(!shown.contains("abandon"));
        assert!(!shown.contains("MapleOrbit"));

        // Not in the file. (A kit sealed to a local id does carry that id:
        // see `a_kit_sealed_to_a_local_id_is_for_a_file_alone`.)
        let text = String::from_utf8(file).unwrap();
        for (index, secret) in [
            "abandon",
            "MapleOrbit",
            "sortedmulti",
            "xpubA",
            "Family",
            CUBE_UUID,
        ]
        .iter()
        .enumerate()
        {
            // Names the fixture's index, never the secret itself.
            assert!(
                !text.contains(secret),
                "secret #{} is in the kit file",
                index
            );
        }

        // Not in debug output: no ciphertext, no Cube id.
        let parts = kit.connect_parts().unwrap();
        let debug = format!("{:?} {:?} {:?}", kit, kit.header(), parts);
        assert!(!debug.contains(parts.encrypted_cube_seed()));
        assert!(!debug.contains(parts.encrypted_wallet_descriptor().unwrap()));
        assert!(!debug.contains(BOUND_TO));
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
        // A character that reverses the text after it is dropped.
        assert_eq!(
            file_name("Cube\u{202E}tikebuc", date),
            "Cube tikebuc Recovery Kit 2026-12-02.cubekit"
        );
        assert_eq!(
            file_name("Bóveda 家族", date),
            "Bóveda 家族 Recovery Kit 2026-12-02.cubekit"
        );
        // Joiners stay, so a family emoji and Persian spelling are kept whole.
        assert_eq!(
            file_name("👨\u{200D}👩\u{200D}👧 می\u{200C}خواهم", date),
            "👨\u{200D}👩\u{200D}👧 می\u{200C}خواهم Recovery Kit 2026-12-02.cubekit"
        );
        // Soft hyphens, word joiners and a byte-order mark are dropped.
        assert_eq!(
            file_name("Sav\u{00AD}ings\u{2060}\u{FEFF} \u{061C}Cube", date),
            "Sav ings Cube Recovery Kit 2026-12-02.cubekit"
        );
        for empty in ["", "   ", "..", "\u{0}", "\u{202E}"] {
            assert_eq!(
                file_name(empty, date),
                "Cube Recovery Kit 2026-12-02.cubekit",
                "{:?}",
                empty
            );
        }

        // A long name is cut by bytes, on a character boundary, so the whole
        // file name fits the 255 bytes a file system allows.
        let suffix = " Recovery Kit 2026-12-02.cubekit";
        assert_eq!(
            file_name(&"a".repeat(400), date),
            format!("{}{}", "a".repeat(120), suffix)
        );
        let wide = file_name(&"家".repeat(400), date);
        assert_eq!(wide, format!("{}{}", "家".repeat(40), suffix));
        assert!(file_name(&"😀".repeat(400), date).len() <= 255);
        assert_eq!(
            file_name(&format!("{}. tail", "a".repeat(119)), date),
            format!("{}{}", "a".repeat(119), suffix)
        );
    }
}
