//! Private credential path for protected Desktop Recovery Kit QA.
use coincube_core::miniscript::bitcoin::hashes::{sha256, Hash, HashEngine};
use coincube_gui::services::unlock::device_secret::integration;
use rand::{rngs::OsRng, Rng, RngCore};
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

const REQUEST_SIZE: usize = 34;
const RECORD_SIZE: usize = 40;

fn private_descriptor(fd: libc::c_int) -> bool {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat initializes the supplied buffer on success.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: fstat succeeded above.
    let mode = unsafe { stat.assume_init() }.st_mode & libc::S_IFMT;
    matches!(mode, libc::S_IFIFO | libc::S_IFSOCK)
}

fn account(chain: u8, capability: &[u8]) -> Option<String> {
    if !matches!(chain, 1 | 2) || capability.len() != 32 || capability.iter().all(|byte| *byte == 0)
    {
        return None;
    }
    let mut hash = sha256::Hash::engine();
    hash.input(b"coincube-gui-recovery-credentials-v1\0");
    hash.input(&[chain]);
    hash.input(capability);
    Some(sha256::Hash::from_engine(hash).to_string())
}

fn new_record() -> Zeroizing<[u8; RECORD_SIZE]> {
    let mut record = Zeroizing::new([0; RECORD_SIZE]);
    OsRng.fill_bytes(&mut record[..32]);
    let original = OsRng.gen_range(0..10_000);
    let restored = (original + OsRng.gen_range(1..10_000)) % 10_000;
    record[32..36].copy_from_slice(Zeroizing::new(format!("{original:04}")).as_bytes());
    record[36..40].copy_from_slice(Zeroizing::new(format!("{restored:04}")).as_bytes());
    record
}

fn credential(record: &[u8], op: u8) -> Option<Zeroizing<Vec<u8>>> {
    if record.len() != RECORD_SIZE
        || !record[32..].iter().all(u8::is_ascii_digit)
        || record[32..36] == record[36..40]
    {
        return None;
    }
    Some(match op {
        1 => Zeroizing::new(hex::encode(&record[..32]).into_bytes()),
        2 => Zeroizing::new(record[32..36].to_vec()),
        3 => Zeroizing::new(record[36..40].to_vec()),
        _ => return None,
    })
}

pub(super) fn run() -> Option<()> {
    if !private_descriptor(0) || !private_descriptor(1) {
        return None;
    }
    let mut request = Zeroizing::new(Vec::with_capacity(REQUEST_SIZE + 1));
    io::stdin()
        .lock()
        .take((REQUEST_SIZE + 1) as u64)
        .read_to_end(&mut request)
        .ok()?;
    if request.len() != REQUEST_SIZE || request[0] > 3 {
        return None;
    }
    let op = request[0];
    let account = account(request[1], &request[2..])?;
    if op == 0 {
        let record = new_record();
        if !integration::add(&account, &record[..]).ok()? {
            return None;
        }
        integration::verify(&account).ok()?;
        let readback = integration::load(&account).ok()??;
        if readback.as_slice() != &record[..] {
            return None;
        }
        return Some(());
    }
    integration::verify(&account).ok()?;
    let record = integration::load(&account).ok()??;
    io::stdout()
        .lock()
        .write_all(&credential(&record, op)?)
        .ok()?;
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_capability_uses_distinct_accounts_for_the_two_chains() {
        let capability = [42; 32];
        assert_ne!(account(1, &capability), account(2, &capability));
        assert_ne!(account(1, &capability), account(1, &[24; 32]));
        assert!(account(0, &capability).is_none());
        assert!(account(1, &[0; 32]).is_none());
    }

    #[test]
    fn private_record_has_distinct_pins_and_a_valid_recovery_password() {
        let record = new_record();
        let password = credential(&record[..], 1).unwrap();
        let original = credential(&record[..], 2).unwrap();
        let restored = credential(&record[..], 3).unwrap();
        assert_eq!(password.len(), 64);
        assert_eq!(original.len(), 4);
        assert_eq!(restored.len(), 4);
        assert!(original != restored);
        assert!(credential(&record[..39], 1).is_none());
        assert!(credential(&record[..], 4).is_none());
    }
}
