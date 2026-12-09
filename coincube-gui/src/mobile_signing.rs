//! What both Mobile signing rails share: the PSBT wire codec and the BTCB2
//! capability rule.
//!
//! The Connect rail (`app/state/vault/keychain_sign.rs`) and the Wi-Fi rail
//! (`phone_signer`, `PhoneSigner::sign_tx`) send the same PSBT to the same
//! COINCUBE Mobile and read back the same result, so they use one codec. The
//! wallet's signature format selects it, never the remote bytes: on a Bitcoin
//! chain it is the plain PSBT serialisation; on a Bitcoin Blake2b Vault the
//! internal unified records travel as standard `PSBT_IN_PARTIAL_SIG` entries
//! with the `ALL|UNIFIED` sighash byte (`coincube_core::psbt_unified`).

use coincube_core::miniscript::bitcoin::{
    bip32::Fingerprint,
    ecdsa,
    hashes::Hash,
    psbt::{Input, Psbt},
    secp256k1::{Message, Secp256k1},
    sighash::{EcdsaSighashType, SighashCache},
    PublicKey, TxOut, Witness,
};

/// The capability a phone sends when it implements the signing identity
/// contract (chain stated and checked on every session).
pub const CHAIN_IDENTITY_CAPABILITY: &str = "chain-identity-v1";

/// The capability a phone sends only when it has loaded the unified signing
/// library and can produce `ALL|UNIFIED` signatures (contract §2.6, master
/// decisions 16 and 22). It replaces `btcb2-unified-v1`, which builds released
/// before the library shipped send without being able to sign: a phone that
/// stores only the old name reads as an outdated app.
pub const BTCB2_UNIFIED_CAPABILITY: &str = "btcb2-unified-v2";

/// The BTCB2 capability rule, one function for both rails: a phone may sign a
/// Bitcoin Blake2b Vault only when its capability list carries both literals,
/// compared exactly. A statement about the phone, never about a signature:
/// replay status still comes only from verified signatures.
pub fn btcb2_signing_capable(capabilities: &[String]) -> bool {
    [CHAIN_IDENTITY_CAPABILITY, BTCB2_UNIFIED_CAPABILITY]
        .iter()
        .all(|required| capabilities.iter().any(|value| value == required))
}

/// Encode `psbt` for a phone. `unified` is the wallet's signature format
/// (`uses_unified_signatures`: a Bitcoin Blake2b Vault), never a property of
/// remote bytes.
pub fn signing_wire_psbt(unified: bool, psbt: Psbt) -> Result<Vec<u8>, String> {
    if unified {
        let internal =
            coincube_core::psbt_unified::UnifiedPsbt::from_psbt(psbt).map_err(|e| e.to_string())?;
        coincube_core::psbt_unified::export_standard(&internal).map_err(|e| e.to_string())
    } else {
        Ok(psbt.serialize())
    }
}

/// Decode a phone's result in the same format [`signing_wire_psbt`] sent.
pub fn returned_wire_psbt(unified: bool, bytes: &[u8]) -> Result<Psbt, String> {
    if unified {
        // This strict importer accepts standard 0x21 and legacy internal records;
        // it rejects duplicate/conflicting namespaces. Never retry a failed parse.
        coincube_core::psbt_unified::import_standard(bytes)
            .map(|internal| internal.psbt().clone())
            .map_err(|e| e.to_string())
    } else {
        Psbt::deserialize(bytes).map_err(|e| e.to_string())
    }
}

/// Bitcoin Mobile wallets can finalize an input before returning its PSBT.
/// Desktop retains its original PSBT and merges only signatures. Recover the
/// target's verified signature from a native P2WSH witness when it was removed
/// from the partial signatures by finalization.
pub(crate) fn recover_mobile_witness_signatures(
    local: &Psbt,
    returned: &mut Psbt,
    fingerprint: Fingerprint,
) -> Result<(), String> {
    if !returned
        .inputs
        .iter()
        .any(|input| input.final_script_witness.is_some())
    {
        return Ok(());
    }
    if returned.unsigned_tx != local.unsigned_tx || returned.inputs.len() != local.inputs.len() {
        return Err("The returned PSBT describes a different transaction.".into());
    }

    let mut sighashes = SighashCache::new(&local.unsigned_tx);
    for (index, input) in returned.inputs.iter_mut().enumerate() {
        let Some(witness) = input.final_script_witness.as_ref() else {
            continue;
        };
        if input
            .final_script_sig
            .as_ref()
            .is_some_and(|script| !script.is_empty())
        {
            return Err("Mobile finalized an input that is not native P2WSH.".into());
        }
        let local_input = &local.inputs[index];
        let prevout = coincube_core::spend::authenticate_previous_output(
            &local.unsigned_tx.input[index].previous_output,
            local_input.non_witness_utxo.as_ref(),
            local_input.witness_utxo.as_ref(),
        )
        .map_err(|error| format!("The local PSBT's spent output could not be verified: {error}"))?;
        let (pubkey, signature) = verify_mobile_witness_signature(
            &mut sighashes,
            index,
            local_input,
            &prevout,
            witness,
            fingerprint,
        )?;
        // Keep only the verified signature from this finalized input. Use the
        // local transaction, derivations and scripts when merging.
        *input = Input::default();
        input.partial_sigs.insert(pubkey, signature);
    }
    Ok(())
}

fn verify_mobile_witness_signature(
    sighashes: &mut SighashCache<&coincube_core::miniscript::bitcoin::Transaction>,
    index: usize,
    local: &Input,
    prevout: &TxOut,
    witness: &Witness,
    fingerprint: Fingerprint,
) -> Result<(PublicKey, ecdsa::Signature), String> {
    let script = local
        .witness_script
        .as_ref()
        .filter(|script| {
            script.to_p2wsh() == prevout.script_pubkey && witness.last() == Some(script.as_bytes())
        })
        .ok_or("The Mobile witness does not match the local P2WSH script.")?;
    let all = EcdsaSighashType::All;
    if local
        .sighash_type
        .is_some_and(|requested| requested != all.into())
    {
        return Err("The local PSBT does not request SIGHASH_ALL.".into());
    }
    let digest = sighashes
        .p2wsh_signature_hash(index, script, prevout.value, all)
        .map_err(|_| "The local PSBT could not produce a signing digest.")?;
    let message = Message::from_digest(digest.to_byte_array());
    let secp = Secp256k1::verification_only();
    let mut verified = None;
    for signature in witness
        .iter()
        .take(witness.len().saturating_sub(1))
        .filter_map(|item| ecdsa::Signature::from_slice(item).ok())
        .filter(|signature| signature.sighash_type == all)
    {
        for (&public_key, _) in local
            .bip32_derivation
            .iter()
            .filter(|(_, origin)| origin.0 == fingerprint)
        {
            if secp
                .verify_ecdsa(&message, &signature.signature, &public_key)
                .is_ok()
            {
                let candidate = (PublicKey::new(public_key), signature);
                if verified.is_some_and(|found| found != candidate)
                    || local
                        .partial_sigs
                        .get(&candidate.0)
                        .is_some_and(|existing| existing != &signature)
                {
                    return Err("The Mobile witness contains conflicting signatures.".into());
                }
                verified = Some(candidate);
            }
        }
    }
    verified
        .ok_or_else(|| "The Mobile witness has no valid signature from the requested key.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_btcb2_capability_rule_needs_both_exact_literals() {
        let caps = |values: &[&str]| values.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        assert!(btcb2_signing_capable(&caps(&[
            "chain-identity-v1",
            "btcb2-unified-v2"
        ])));
        for refused in [
            caps(&[]),
            caps(&["chain-identity-v1"]),
            caps(&["btcb2-unified-v2"]),
            caps(&["chain-identity-v1", "btcb2-unified-v1"]),
            caps(&[" chain-identity-v1", "BTCB2-UNIFIED-V2"]),
        ] {
            assert!(!btcb2_signing_capable(&refused), "{:?}", refused);
        }
    }
}
