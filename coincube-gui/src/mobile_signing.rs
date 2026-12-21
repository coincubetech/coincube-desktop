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

use std::collections::BTreeMap;

use coincube_core::miniscript::bitcoin::{
    bip32::Fingerprint,
    ecdsa,
    hashes::Hash,
    psbt::{Input, Psbt, PsbtSighashType},
    secp256k1::{Message, Secp256k1, VerifyOnly, XOnlyPublicKey},
    sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType},
    taproot::{self, ControlBlock, LeafVersion, TapLeafHash},
    PublicKey, Script, ScriptBuf, Transaction, TxOut, Witness,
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
/// target's verified signature(s) from a finalized native P2WSH or Taproot
/// witness when finalization removed them from the partial signature fields.
pub(crate) fn recover_mobile_witness_signatures(
    local: &Psbt,
    returned: &mut Psbt,
    fingerprint: Fingerprint,
    is_taproot: bool,
) -> Result<(), String> {
    if !returned
        .inputs
        .iter()
        .any(|input| input.final_script_witness.is_some())
    {
        return Ok(());
    }
    if returned.unsigned_tx != local.unsigned_tx
        || returned.inputs.len() != local.inputs.len()
        || local.inputs.len() != local.unsigned_tx.input.len()
    {
        return Err("The returned PSBT describes a different transaction.".into());
    }

    if is_taproot {
        recover_mobile_taproot_signatures(local, returned, fingerprint)
    } else {
        recover_mobile_p2wsh_signatures(local, returned, fingerprint)
    }
}

fn recover_mobile_taproot_signatures(
    local: &Psbt,
    returned: &mut Psbt,
    fingerprint: Fingerprint,
) -> Result<(), String> {
    let secp = Secp256k1::verification_only();
    let mut sighashes = SighashCache::new(&local.unsigned_tx);
    let prevouts = authenticate_all_prevouts(local)?;
    let mut recovered_inputs = Vec::new();
    for (index, input) in returned.inputs.iter().enumerate() {
        let Some(witness) = input.final_script_witness.as_ref() else {
            continue;
        };
        if input
            .final_script_sig
            .as_ref()
            .is_some_and(|script| !script.is_empty())
        {
            return Err("Mobile finalized an input that is not native Taproot.".into());
        }
        let recovered = verify_mobile_taproot_witness(
            &secp,
            &mut sighashes,
            index,
            &local.inputs[index],
            &prevouts,
            witness,
            fingerprint,
        )?;
        recovered_inputs.push((index, recovered));
    }
    for (index, recovered) in recovered_inputs {
        // Keep only the verified signature(s) from this finalized input.
        // Use the local transaction, derivations and scripts when merging.
        let mut clean = Input::default();
        match recovered {
            RecoveredTaproot::KeyPath(signature) => {
                clean.tap_key_sig = Some(signature);
            }
            RecoveredTaproot::ScriptPath(signatures) => {
                clean.tap_script_sigs = signatures;
            }
        }
        returned.inputs[index] = clean;
    }
    Ok(())
}

fn recover_mobile_p2wsh_signatures(
    local: &Psbt,
    returned: &mut Psbt,
    fingerprint: Fingerprint,
) -> Result<(), String> {
    let secp = Secp256k1::verification_only();
    let mut sighashes = SighashCache::new(&local.unsigned_tx);
    let mut recovered_inputs = Vec::new();
    for (index, input) in returned.inputs.iter().enumerate() {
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
            &secp,
            &mut sighashes,
            index,
            local_input,
            &prevout,
            witness,
            fingerprint,
        )?;
        recovered_inputs.push((index, pubkey, signature));
    }
    for (index, pubkey, signature) in recovered_inputs {
        // Keep only the verified signature from this finalized input. Use the
        // local transaction, derivations and scripts when merging.
        let mut clean = Input::default();
        clean.partial_sigs.insert(pubkey, signature);
        returned.inputs[index] = clean;
    }
    Ok(())
}

enum RecoveredTaproot {
    KeyPath(taproot::Signature),
    ScriptPath(BTreeMap<(XOnlyPublicKey, TapLeafHash), taproot::Signature>),
}

fn authenticate_all_prevouts(local: &Psbt) -> Result<Vec<TxOut>, String> {
    local
        .inputs
        .iter()
        .enumerate()
        .map(|(index, local_input)| {
            coincube_core::spend::authenticate_previous_output(
                &local.unsigned_tx.input[index].previous_output,
                local_input.non_witness_utxo.as_ref(),
                local_input.witness_utxo.as_ref(),
            )
            .map_err(|error| {
                format!("The local PSBT's spent output could not be verified: {error}")
            })
        })
        .collect()
}

fn taproot_sighash_allowed(requested: Option<PsbtSighashType>, actual: TapSighashType) -> bool {
    if !matches!(actual, TapSighashType::Default | TapSighashType::All) {
        return false;
    }
    requested.is_none_or(|req| req == PsbtSighashType::from(actual))
}

struct TaprootWitnessInput<'a> {
    index: usize,
    local: &'a Input,
    prevouts: &'a [TxOut],
    internal_key: XOnlyPublicKey,
    output_key: XOnlyPublicKey,
}

fn verify_mobile_taproot_witness(
    secp: &Secp256k1<VerifyOnly>,
    sighashes: &mut SighashCache<&Transaction>,
    index: usize,
    local: &Input,
    prevouts: &[TxOut],
    witness: &Witness,
    fingerprint: Fingerprint,
) -> Result<RecoveredTaproot, String> {
    if witness.is_empty() {
        return Err("The Mobile Taproot witness is empty.".into());
    }
    if witness.len() >= 2
        && witness
            .last()
            .is_some_and(|item| item.first() == Some(&0x50))
    {
        return Err("The Mobile Taproot witness contains an unsupported annex.".into());
    }
    if let Some(requested) = local.sighash_type {
        if requested != PsbtSighashType::from(TapSighashType::Default)
            && requested != PsbtSighashType::from(TapSighashType::All)
        {
            return Err(
                "The local PSBT does not request Taproot SIGHASH_DEFAULT or SIGHASH_ALL.".into(),
            );
        }
    }

    let prevout = &prevouts[index];
    if !prevout.script_pubkey.is_p2tr() {
        return Err("The local spent output is not native Taproot.".into());
    }
    let output_key = prevout
        .script_pubkey
        .as_bytes()
        .get(2..)
        .and_then(|bytes| XOnlyPublicKey::from_slice(bytes).ok())
        .ok_or("The local spent output has an invalid Taproot key.")?;
    let internal_key = local
        .tap_internal_key
        .ok_or("The local Taproot PSBT input is missing its internal key.")?;
    if ScriptBuf::new_p2tr(secp, internal_key, local.tap_merkle_root) != prevout.script_pubkey {
        return Err("The local Taproot PSBT metadata does not match the spent output.".into());
    }

    let input = TaprootWitnessInput {
        index,
        local,
        prevouts,
        internal_key,
        output_key,
    };
    if witness.len() == 1 {
        verify_mobile_taproot_key_path(secp, sighashes, input, witness, fingerprint)
    } else {
        verify_mobile_taproot_script_path(secp, sighashes, input, witness, fingerprint)
    }
}

fn verify_mobile_taproot_key_path(
    secp: &Secp256k1<VerifyOnly>,
    sighashes: &mut SighashCache<&Transaction>,
    input: TaprootWitnessInput<'_>,
    witness: &Witness,
    fingerprint: Fingerprint,
) -> Result<RecoveredTaproot, String> {
    let TaprootWitnessInput {
        index,
        local,
        prevouts,
        internal_key,
        output_key,
    } = input;
    if !local
        .tap_key_origins
        .get(&internal_key)
        .is_some_and(|(_, origin)| origin.0 == fingerprint)
    {
        return Err("The Mobile Taproot key-path witness is not from the requested key.".into());
    }
    let signature = taproot::Signature::from_slice(&witness[0])
        .map_err(|_| "The Mobile Taproot key-path signature is malformed.")?;
    if !taproot_sighash_allowed(local.sighash_type, signature.sighash_type) {
        return Err("The Mobile Taproot signature uses an unsupported sighash type.".into());
    }
    let digest = sighashes
        .taproot_key_spend_signature_hash(index, &Prevouts::All(prevouts), signature.sighash_type)
        .map_err(|_| "The local PSBT could not produce a Taproot key-path signing digest.")?;
    let message = Message::from_digest(digest.to_byte_array());
    secp.verify_schnorr(&signature.signature, &message, &output_key)
        .map_err(|_| "The Mobile witness has no valid signature from the requested key.")?;
    if local
        .tap_key_sig
        .is_some_and(|existing| existing != signature)
    {
        return Err("The Mobile witness contains conflicting signatures.".into());
    }
    Ok(RecoveredTaproot::KeyPath(signature))
}

fn verify_mobile_taproot_script_path(
    secp: &Secp256k1<VerifyOnly>,
    sighashes: &mut SighashCache<&Transaction>,
    input: TaprootWitnessInput<'_>,
    witness: &Witness,
    fingerprint: Fingerprint,
) -> Result<RecoveredTaproot, String> {
    let TaprootWitnessInput {
        index,
        local,
        prevouts,
        internal_key,
        output_key,
    } = input;
    let control_bytes = witness
        .last()
        .ok_or("The Mobile Taproot script-path witness is missing a control block.")?;
    let script_bytes = &witness[witness.len() - 2];
    let control_block = ControlBlock::decode(control_bytes)
        .map_err(|_| "The Mobile Taproot control block is malformed.")?;
    if control_block.leaf_version != LeafVersion::TapScript
        || control_block.internal_key != internal_key
    {
        return Err("The Mobile Taproot control block does not match the local input.".into());
    }
    let script = Script::from_bytes(script_bytes);
    if local
        .tap_scripts
        .get(&control_block)
        .map(|(s, v)| (s.as_script(), *v))
        != Some((script, LeafVersion::TapScript))
    {
        return Err("The Mobile Taproot script is not in the local PSBT.".into());
    }
    if !control_block.verify_taproot_commitment(secp, output_key, script) {
        return Err("The Mobile Taproot commitment check failed.".into());
    }
    let leaf_hash = TapLeafHash::from_script(script, LeafVersion::TapScript);
    let target_keys: Vec<XOnlyPublicKey> = local
        .tap_key_origins
        .iter()
        .filter(|(_, (leaves, origin))| origin.0 == fingerprint && leaves.contains(&leaf_hash))
        .map(|(&pubkey, _)| pubkey)
        .collect();
    if target_keys.is_empty() {
        return Err("The requested key is not part of the finalized Taproot script.".into());
    }

    let mut recovered: BTreeMap<(XOnlyPublicKey, TapLeafHash), taproot::Signature> =
        BTreeMap::new();
    for signature in witness
        .iter()
        .take(witness.len() - 2)
        .filter_map(|item| taproot::Signature::from_slice(item).ok())
        .filter(|signature| taproot_sighash_allowed(local.sighash_type, signature.sighash_type))
    {
        let digest = sighashes
            .taproot_script_spend_signature_hash(
                index,
                &Prevouts::All(prevouts),
                leaf_hash,
                signature.sighash_type,
            )
            .map_err(|_| {
                "The local PSBT could not produce a Taproot script-path signing digest."
            })?;
        let message = Message::from_digest(digest.to_byte_array());
        for &pubkey in &target_keys {
            if secp
                .verify_schnorr(&signature.signature, &message, &pubkey)
                .is_ok()
            {
                insert_verified_taproot_signature(
                    &mut recovered,
                    local,
                    (pubkey, leaf_hash),
                    signature,
                )?;
            }
        }
    }
    if recovered.is_empty() {
        return Err("The Mobile witness has no valid signature from the requested key.".into());
    }
    Ok(RecoveredTaproot::ScriptPath(recovered))
}

fn insert_verified_taproot_signature(
    recovered: &mut BTreeMap<(XOnlyPublicKey, TapLeafHash), taproot::Signature>,
    local: &Input,
    key: (XOnlyPublicKey, TapLeafHash),
    signature: taproot::Signature,
) -> Result<(), String> {
    if recovered
        .get(&key)
        .is_some_and(|existing| existing != &signature)
        || local
            .tap_script_sigs
            .get(&key)
            .is_some_and(|existing| existing != &signature)
    {
        return Err("The Mobile witness contains conflicting signatures.".into());
    }
    recovered.insert(key, signature);
    Ok(())
}

fn verify_mobile_witness_signature(
    secp: &Secp256k1<VerifyOnly>,
    sighashes: &mut SighashCache<&Transaction>,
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
