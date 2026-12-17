//! Private stdin/stdout bridge for tests/e2e. Never registers devices or broadcasts.
//! Build with --features integration-tests --example testnet4_connect.

#[cfg(not(feature = "integration-tests"))]
fn main() {
    println!("{{\"ok\":false,\"code\":\"integration_feature_required\"}}");
    std::process::exit(2);
}

#[cfg(feature = "integration-tests")]
fn main() {
    // Libraries have no logging subscriber; only our fixed JSON protocol is emitted.
    // Do not let a panic accidentally print a descriptor or secret-bearing value.
    std::panic::set_hook(Box::new(|_| {}));
    let result = std::panic::catch_unwind(run::main).unwrap_or(Err("native_panic"));
    match result {
        Ok(value) => println!("{}", value),
        Err(code) => {
            println!("{}", serde_json::json!({"ok":false,"code":code}));
            std::process::exit(2);
        }
    }
}

#[cfg(feature = "integration-tests")]
mod run {
    use std::{
        collections::{BTreeMap, BTreeSet},
        fs::{self, OpenOptions},
        io::{Read, Write},
        path::{Path, PathBuf},
        str::FromStr,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use coincube_core::{
        chain::ChainId,
        descriptors::{CoincubeDescriptor, PathInfo},
        miniscript::{
            bitcoin::{bip32::Fingerprint, consensus, psbt::Psbt, secp256k1, Network, Transaction},
            psbt::PsbtExt,
        },
        psbt_unified::{unified_signatures, UnifiedPsbt},
        unified_finalize::{finalize_p2wsh_all_unified, verify_all_signatures},
    };
    use coincube_gui::{
        app::{
            state::vault::psbt::merge_testnet4_integration_signatures,
            wallet::descriptor_id_fingerprint,
        },
        dir::CoincubeDirectory,
        mobile_signing::{btcb2_signing_capable, returned_wire_psbt, signing_wire_psbt},
        services::{
            coincube::{CoincubeClient, CoincubeError},
            connect::{
                client::cache::{Account, ConnectCache},
                crypto::{seal_to_device, DeviceTransportKey},
                grpc::{
                    self, connect_v1::*, interceptor::AuthInterceptor, session::GrpcSessionClient,
                },
            },
        },
    };
    use serde::Deserialize;
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};

    type Result<T> = std::result::Result<T, &'static str>;
    const MAX_FILE: u64 = 4_000_000;
    const GRPC: &str = "https://grpc.coincube.io:443";
    const REST: &str = "https://api.coincube.io";

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        action: String,
        network: String,
        profile_dir: PathBuf,
        psbt_file: PathBuf,
        descriptor_file: PathBuf,
        expected_txid: String,
        cube_id: u64,
        vault_id: String,
        target_key_id: String,
        target_fingerprint: String,
        request_id: String,
        session_id: Option<String>,
        output_psbt_file: Option<PathBuf>,
        authorize_abort: Option<String>,
        abort_binding: Option<AbortBinding>,
        restored_vault: Option<RestoredVault>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RestoredVault {
        cube_uuid: String,
        master_fingerprint: Fingerprint,
        descriptor_sha256: String,
        target_device_id: String,
        creator_device_sha256: Option<String>,
        connect_issuer_receipt_sha256: Option<String>,
        owner_user_id: u32,
        psbt_sha256: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AbortBinding {
        owner_user_id: u32,
        creator_identity: String,
        psbt_sha256: String,
    }

    fn check(condition: bool, code: &'static str) -> Result<()> {
        if condition {
            Ok(())
        } else {
            Err(code)
        }
    }

    fn hex_string(value: &str, length: usize) -> bool {
        value.len() == length
            && value
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    }

    fn valid_request_id(request_id: &str) -> bool {
        request_id.len() == 36
            && request_id.bytes().enumerate().all(|(i, b)| {
                if [8, 13, 18, 23].contains(&i) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit() && !b.is_ascii_uppercase()
                }
            })
    }

    fn validate_input(input: &Input) -> Result<ChainId> {
        let chain = match input.network.as_str() {
            "testnet4" => ChainId::Testnet4,
            "bitcoin-blake2b-testnet4" => ChainId::BitcoinBlake2bTestnet4,
            _ => return Err("wrong_network"),
        };
        check(
            chain == ChainId::Testnet4 || input.action != "cleanup_audit",
            "cleanup_audit_requires_testnet4",
        )?;
        check(
            !chain.is_blake2b() || input.restored_vault.is_some(),
            "restored_vault_binding_required",
        )?;
        if let Some(restored) = &input.restored_vault {
            let creator_device_sha256 = restored
                .creator_device_sha256
                .as_deref()
                .ok_or("restored_creator_device_required")?;
            check(
                valid_request_id(&restored.cube_uuid)
                    && hex_string(&restored.descriptor_sha256, 64)
                    && hex_string(&restored.psbt_sha256, 64)
                    && hex_string(creator_device_sha256, 64)
                    && !restored.target_device_id.is_empty()
                    && restored.target_device_id.len() <= 128
                    && restored.owner_user_id > 0
                    && restored.master_fingerprint.to_string() != input.target_fingerprint,
                "invalid_restored_vault_binding",
            )?;
        }
        check(
            matches!(
                input.action.as_str(),
                "inspect" | "request" | "collect" | "cancel" | "cleanup_audit"
            ),
            "invalid_action",
        )?;
        check(
            hex_string(&input.expected_txid, 64) && hex_string(&input.target_fingerprint, 8),
            "invalid_identity",
        )?;
        check(
            input.cube_id > 0
                && input.vault_id.parse::<u64>().unwrap_or(0) > 0
                && input.target_key_id.parse::<u64>().unwrap_or(0) > 0,
            "invalid_identity",
        )?;
        check(valid_request_id(&input.request_id), "invalid_request_id")?;
        for path in [&input.profile_dir, &input.psbt_file, &input.descriptor_file] {
            check(path.is_absolute(), "absolute_paths_required")?;
        }
        if matches!(input.action.as_str(), "collect" | "cancel") {
            check(
                input
                    .session_id
                    .as_ref()
                    .is_some_and(|id| !id.is_empty() && id.len() < 128),
                "session_id_required",
            )?;
        }
        validate_abort_input(input)?;
        if input.action == "collect" {
            check(
                input.output_psbt_file.as_ref().is_some_and(|p| {
                    p.is_absolute() && p != &input.psbt_file && p != &input.descriptor_file
                }),
                "output_file_required",
            )?;
        }
        Ok(chain)
    }

    fn validate_abort_input(input: &Input) -> Result<()> {
        if input.action == "cancel" {
            check(
                input
                    .authorize_abort
                    .as_ref()
                    .is_some_and(|v| !v.trim().is_empty() && v.len() <= 512),
                "abort_authorization_required",
            )?;
            let binding = input
                .abort_binding
                .as_ref()
                .ok_or("abort_binding_required")?;
            check(
                binding.owner_user_id > 0
                    && hex_string(&binding.creator_identity, 64)
                    && hex_string(&binding.psbt_sha256, 64),
                "invalid_abort_binding",
            )?;
        } else {
            check(
                input.authorize_abort.is_none() && input.abort_binding.is_none(),
                "unexpected_abort_authorization",
            )?;
        }
        Ok(())
    }

    fn request_note(input: &Input) -> String {
        let label = if input.network == ChainId::BitcoinBlake2bTestnet4.api_str() {
            "Bitcoin Blake2b Testnet4"
        } else {
            "Testnet4"
        };
        format!("{label} QA {}", input.request_id)
    }

    fn private_read(path: &Path) -> Result<String> {
        let metadata = fs::symlink_metadata(path).map_err(|_| "fixture_file_unavailable")?;
        check(
            metadata.is_file() && !metadata.file_type().is_symlink() && metadata.len() <= MAX_FILE,
            "invalid_fixture_file",
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            check(
                metadata.permissions().mode() & 0o077 == 0,
                "private_file_permissions_required",
            )?;
        }
        fs::read_to_string(path).map_err(|_| "fixture_file_unavailable")
    }

    fn atomic_private_write(path: &Path, text: &str) -> Result<()> {
        let parent = path.parent().ok_or("output_file_required")?;
        check(parent.is_dir(), "output_directory_unavailable")?;
        if let Ok(metadata) = fs::symlink_metadata(path) {
            check(
                metadata.is_file() && !metadata.file_type().is_symlink(),
                "invalid_output_file",
            )?;
        }
        let tmp = parent.join(format!(
            ".testnet4-native-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let outcome = (|| {
            let mut file = options.open(&tmp).map_err(|_| "output_write_failed")?;
            file.write_all(text.as_bytes())
                .map_err(|_| "output_write_failed")?;
            file.sync_all().map_err(|_| "output_write_failed")?;
            fs::rename(&tmp, path).map_err(|_| "output_write_failed")?;
            fs::File::open(parent)
                .and_then(|d| d.sync_all())
                .map_err(|_| "output_write_failed")?;
            Ok(())
        })();
        if outcome.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        outcome
    }

    /// Verify the prepared transaction against authenticated prevouts and descriptor
    /// derivations before any remote mutation. Only native P2WSH primary spends.
    fn fixture(input: &Input, chain: ChainId) -> Result<(CoincubeDescriptor, Psbt, Fingerprint)> {
        let descriptor = CoincubeDescriptor::from_str(private_read(&input.descriptor_file)?.trim())
            .map_err(|_| "invalid_descriptor")?;
        if let Some(restored) = &input.restored_vault {
            check(
                hex::encode(Sha256::digest(descriptor.to_string().as_bytes()))
                    == restored.descriptor_sha256
                    && descriptor.contains_fingerprint_in_path(restored.master_fingerprint, None),
                "restored_descriptor_mismatch",
            )?;
        }
        let psbt =
            Psbt::from_str(private_read(&input.psbt_file)?.trim()).map_err(|_| "invalid_psbt")?;
        if let Some(restored) = &input.restored_vault {
            check(
                hex::encode(Sha256::digest(psbt.serialize())) == restored.psbt_sha256,
                "restored_psbt_mismatch",
            )?;
        }
        let fingerprint =
            Fingerprint::from_str(&input.target_fingerprint).map_err(|_| "invalid_identity")?;
        check(
            descriptor.all_xpubs_net_is(Network::Testnet4),
            "wrong_descriptor_network",
        )?;
        check(
            matches!(descriptor.policy().primary_path(), PathInfo::Multi(2, keys) if keys.len() == 3),
            "expected_two_of_three",
        )?;
        check(
            descriptor.contains_fingerprint_in_path(fingerprint, None),
            "target_not_in_primary_policy",
        )?;
        check(
            psbt.unsigned_tx.compute_txid().to_string() == input.expected_txid,
            "transaction_intent_mismatch",
        )?;
        check(
            !psbt.inputs.is_empty()
                && psbt.inputs.len() <= 100
                && psbt.inputs.len() == psbt.unsigned_tx.input.len()
                && psbt.outputs.len() == psbt.unsigned_tx.output.len(),
            "invalid_psbt",
        )?;
        validate_fixture_prevouts(&descriptor, &psbt)?;
        let signatures = checked_signatures(chain, &psbt)?;
        // Both chains require one spend path and identical sequences across inputs.
        // On Blake2b the legacy maps are empty; checked_signatures verifies the
        // unified signatures above.
        descriptor
            .partial_spend_info(&psbt)
            .map_err(|_| "inconsistent_signature_progress")?;
        for (index, signatures) in signatures.iter().enumerate() {
            let expected = input
                .restored_vault
                .as_ref()
                .map(|binding| binding.master_fingerprint);
            check(
                signatures.len() == 1
                    && signatures.keys().all(|key| {
                        psbt.inputs[index]
                            .bip32_derivation
                            .get(&key.inner)
                            .is_some_and(|(origin, _)| {
                                *origin != fingerprint
                                    && expected.is_none_or(|expected| *origin == expected)
                                    && descriptor.contains_fingerprint_in_path(*origin, None)
                            })
                    }),
                "expected_one_local_signature",
            )?;
        }
        Ok((descriptor, psbt, fingerprint))
    }

    fn validate_fixture_prevouts(descriptor: &CoincubeDescriptor, psbt: &Psbt) -> Result<()> {
        let secp = secp256k1::Secp256k1::verification_only();
        for (txin, pin) in psbt.unsigned_tx.input.iter().zip(&psbt.inputs) {
            check(
                txin.sequence.to_consensus_u32() & 0x8000_0000 != 0,
                "primary_path_required",
            )?;
            let previous = pin
                .non_witness_utxo
                .as_ref()
                .ok_or("authenticated_prevout_required")?;
            check(
                previous.compute_txid() == txin.previous_output.txid,
                "prevout_mismatch",
            )?;
            let prevout = previous
                .output
                .get(txin.previous_output.vout as usize)
                .ok_or("prevout_mismatch")?;
            check(
                pin.witness_utxo.as_ref() == Some(prevout),
                "prevout_mismatch",
            )?;
            let script = pin.witness_script.as_ref().ok_or("p2wsh_required")?;
            check(
                script.to_p2wsh() == prevout.script_pubkey,
                "prevout_mismatch",
            )?;
            let indexes: BTreeSet<_> = pin
                .bip32_derivation
                .values()
                .filter_map(|(_, path)| path.as_ref().last().copied())
                .filter(|n| n.is_normal())
                .collect();
            check(indexes.len() <= 12, "invalid_derivations")?;
            let mut matched = false;
            for index in indexes {
                for branch in [
                    descriptor.receive_descriptor(),
                    descriptor.change_descriptor(),
                ] {
                    let derived = branch.derive(index, &secp);
                    if derived.script_pubkey() == prevout.script_pubkey {
                        let mut expected = Default::default();
                        derived.update_psbt_in(&mut expected);
                        check(
                            expected.bip32_derivation == pin.bip32_derivation
                                && expected.witness_script == pin.witness_script,
                            "descriptor_origin_mismatch",
                        )?;
                        matched = true;
                    }
                }
            }
            check(matched, "input_not_in_descriptor")?;
        }
        Ok(())
    }

    type InputSignatures = BTreeMap<coincube_core::miniscript::bitcoin::PublicKey, Vec<u8>>;

    fn signature_maps(chain: ChainId, psbt: &UnifiedPsbt) -> Result<Vec<InputSignatures>> {
        let unified = unified_signatures(psbt).map_err(|_| "invalid_psbt_signature")?;
        check(
            chain.is_blake2b() || unified.is_empty(),
            "signature_chain_mismatch",
        )?;
        let mut inputs = Vec::<InputSignatures>::with_capacity(psbt.psbt().inputs.len());
        for input in &psbt.psbt().inputs {
            check(
                input.tap_script_sigs.is_empty()
                    && input.tap_key_sig.is_none()
                    && input.final_script_sig.is_none()
                    && input.final_script_witness.is_none(),
                "unexpected_signature_kind",
            )?;
            check(
                !chain.is_blake2b() || input.partial_sigs.is_empty(),
                "signature_chain_mismatch",
            )?;
            inputs.push(
                input
                    .partial_sigs
                    .iter()
                    .map(|(key, sig)| (*key, sig.to_vec()))
                    .collect(),
            );
        }
        for signature in unified {
            inputs[signature.input_index].insert(signature.public_key, signature.signature);
        }
        Ok(inputs)
    }

    fn checked_signatures(chain: ChainId, psbt: &Psbt) -> Result<Vec<InputSignatures>> {
        let psbt = UnifiedPsbt::from_psbt(psbt.clone()).map_err(|_| "invalid_psbt")?;
        let signatures = signature_maps(chain, &psbt)?;
        verify_all_signatures(&psbt, &secp256k1::Secp256k1::verification_only())
            .map_err(|_| "invalid_existing_signature")?;
        Ok(signatures)
    }

    fn rpc_error(error: tonic::Status) -> &'static str {
        match error.code() {
            tonic::Code::Unauthenticated => "connect_auth_required",
            tonic::Code::PermissionDenied => "connect_permission_denied",
            tonic::Code::Unavailable | tonic::Code::DeadlineExceeded => "connect_unavailable",
            _ => "connect_rpc_refused",
        }
    }

    fn rest_error(error: CoincubeError) -> &'static str {
        match error {
            CoincubeError::Unsuccessful(info) => match info.status_code {
                401 => "connect_auth_required",
                403 => "connect_permission_denied",
                404 => "connect_fixture_not_found",
                429 | 500..=599 => "connect_unavailable",
                _ => "connect_rest_refused",
            },
            CoincubeError::Network(_) | CoincubeError::RateLimited { .. } => "connect_unavailable",
            _ => "connect_response_invalid",
        }
    }

    fn validate_session(
        input: &Input,
        session: &SigningSession,
        descriptor_id: &str,
        device: &str,
        key: &DeviceTransportKey,
        target: &SignerTarget,
    ) -> Result<()> {
        check(
            session.network == input.network
                && session.vault_id == input.vault_id
                && session.request_id == input.request_id
                && session.descriptor_id == descriptor_id
                && session.created_by_device_id == device
                && session.note == request_note(input),
            "session_binding_mismatch",
        )?;
        if matches!(input.action.as_str(), "collect" | "cancel") {
            check(
                input.session_id.as_deref() == Some(session.session_id.as_str()),
                "session_binding_mismatch",
            )?;
        }
        check(
            session.payload_scheme == PayloadScheme::EciesV1 as i32
                && session.psbt.is_empty()
                && session.creator_transport_pubkey == key.public_key()
                && !session.is_recovery_spend,
            "session_encryption_mismatch",
        )?;
        check(
            session.targets.len() == 1
                && session.targets[0].key_id == input.target_key_id
                && session.targets[0].key_fingerprint == input.target_fingerprint
                && session.targets[0].device_id == target.device_id
                // sessionToProto intentionally omits target transport keys;
                // ResolveSigners supplies the key used for the request envelope.
                && (session.targets[0].transport_pubkey.is_empty()
                    || session.targets[0].transport_pubkey == target.transport_pubkey),
            "session_target_mismatch",
        )
    }

    // Cancel only unsigned active requests, or reconcile our exact already-
    // cancelled request. Never adopt rejected/expired/failed or signed states.
    fn cancellation_state(session: &SigningSession, terminal: bool) -> Result<bool> {
        check(
            session.submitted_signatures.is_empty(),
            "abort_signature_present",
        )?;
        if session.status == SessionStatus::Cancelled as i32 {
            return Ok(false);
        }
        check(
            !terminal && (1..=4).contains(&session.status),
            "abort_not_unsigned_or_cancelled",
        )?;
        Ok(true)
    }

    fn collection_progress(
        input: &Input,
        session: &SigningSession,
        descriptor_id: &str,
        device: &str,
        key: &DeviceTransportKey,
        target: &SignerTarget,
    ) -> Result<Value> {
        validate_session(input, session, descriptor_id, device, key, target)?;
        check(
            (1..=6).contains(&session.status),
            "session_terminal_or_unknown",
        )?;
        Ok(json!({"status":session.status,
            "submitted_signature_count":session.submitted_signatures.len()}))
    }

    /// Validate and merge the encrypted signatures returned for this exact request.
    fn merge_returned_signatures(
        input: &Input,
        chain: ChainId,
        session: &SigningSession,
        device: &str,
        key: &DeviceTransportKey,
        psbt: &Psbt,
        fingerprint: Fingerprint,
    ) -> Result<Psbt> {
        let mut merged = psbt.clone();
        let baseline = signature_maps(
            chain,
            &UnifiedPsbt::from_psbt(psbt.clone()).map_err(|_| "invalid_psbt")?,
        )?;
        for signature in &session.submitted_signatures {
            check(
                signature.signed_psbt.is_empty()
                    && signature.device_id == session.targets[0].device_id
                    && signature
                        .signed_key_ids
                        .iter()
                        .any(|id| id == &input.target_key_id),
                "signature_target_mismatch",
            )?;
            let envelope = signature
                .signature_envelope
                .as_ref()
                .ok_or("unencrypted_signature_refused")?;
            check(
                envelope.device_id.is_empty() || envelope.device_id == device,
                "signature_target_mismatch",
            )?;
            let bytes = key
                .open(
                    &envelope.ephemeral_pubkey,
                    &envelope.nonce,
                    &envelope.ciphertext,
                    &input.request_id,
                )
                .map_err(|_| "signature_open_failed")?;
            let delta = returned_wire_psbt(chain.is_blake2b(), &bytes)
                .map_err(|_| "invalid_returned_psbt")?;
            check(
                delta.unsigned_tx == psbt.unsigned_tx && delta.inputs.len() == psbt.inputs.len(),
                "returned_transaction_mismatch",
            )?;
            let returned = signature_maps(
                chain,
                &UnifiedPsbt::from_psbt(delta.clone()).map_err(|_| "invalid_returned_psbt")?,
            )?;
            for (index, signatures) in returned.iter().enumerate() {
                for (pubkey, sig) in signatures {
                    if let Some(existing) = baseline[index].get(pubkey) {
                        check(existing == sig, "signature_conflict")?;
                    } else {
                        check(
                            psbt.inputs[index]
                                .bip32_derivation
                                .get(&pubkey.inner)
                                .is_some_and(|(fp, _)| fp == &fingerprint),
                            "unexpected_signing_key",
                        )?;
                    }
                }
            }
            merge_testnet4_integration_signatures(chain, &mut merged, &delta)
                .map_err(|_| "signature_merge_failed")?;
        }
        Ok(merged)
    }

    fn cleanup_inventory(
        input: &Input,
        owner: u32,
        pending: &ListPendingSessionsResponse,
        decrypt: &ListPendingDecryptRequestsResponse,
    ) -> Value {
        json!({"ok":true,"network":"testnet4","txid":input.expected_txid,
            "owner_user_id":owner,
            "sessions":pending.sessions.iter().map(|s| json!({"vault_id":s.vault_id,
                "key_ids":s.targets.iter().map(|t| t.key_id.clone()).collect::<Vec<_>>()})).collect::<Vec<_>>(),
            "decrypt_cubes":decrypt.requests.iter().map(|r| r.cube_id.clone()).collect::<Vec<_>>() })
    }

    fn resolve_target(
        input: &Input,
        chain: ChainId,
        response: ResolveSignersResponse,
    ) -> Result<SignerTarget> {
        check(
            response.network == chain.api_str(),
            "resolved_vault_network_mismatch",
        )?;
        let mut matches = response.targets.into_iter().filter(|target| {
            target.key_id == input.target_key_id
                && target.key_fingerprint == input.target_fingerprint
        });
        let target = matches.next().ok_or("target_unresolved")?;
        check(matches.next().is_none(), "target_unresolved")?;
        check(
            !target.device_id.is_empty() && target.transport_pubkey.len() == 33,
            "target_transport_unavailable",
        )?;
        if let Some(restored) = &input.restored_vault {
            check(
                target.device_id == restored.target_device_id,
                "restored_target_device_mismatch",
            )?;
        }
        check(
            !chain.is_blake2b() || btcb2_signing_capable(&target.capabilities),
            "target_blake2b_capability_required",
        )?;
        Ok(target)
    }

    fn production_account(cache: &ConnectCache, recovered: bool) -> Result<&Account> {
        let account = cache.active_account().ok_or("connect_auth_required")?;
        // Recovered profiles are written by Desktop. Their configured-origin
        // marker cannot attest that the credential was actually issued here.
        check(
            account.issued_by(recovered.then_some(REST)),
            "connect_wrong_issuer",
        )?;
        Ok(account)
    }

    fn recovered_account<'a>(
        cache: &'a ConnectCache,
        profile: &Path,
        chain: ChainId,
        restored: &RestoredVault,
    ) -> Result<&'a Account> {
        if let Ok(account) = production_account(cache, true) {
            return Ok(account);
        }
        let account = cache.active_account().ok_or("connect_auth_required")?;
        check(account.issued_by(None), "connect_wrong_issuer")?;
        let expected = restored
            .connect_issuer_receipt_sha256
            .as_deref()
            .ok_or("connect_wrong_issuer")?;
        let token_hash = hex::encode(Sha256::digest(account.tokens.access_token.as_bytes()));
        let receipt = private_read(&profile.join(format!("qa-connect-issuer-{token_hash}.json")))?;
        check(
            hex::encode(Sha256::digest(receipt.as_bytes())) == expected,
            "connect_wrong_issuer",
        )?;
        let receipt: Value = serde_json::from_str(&receipt).map_err(|_| "connect_wrong_issuer")?;
        check(
            receipt
                == json!({
                    "version": 1,
                    "chain": chain.api_str(),
                    "origin": REST,
                    "token_sha256": token_hash,
                }),
            "connect_wrong_issuer",
        )?;
        Ok(account)
    }

    fn verify_restored_creator_device(restored: &RestoredVault, device: &str) -> Result<()> {
        let expected_device = restored
            .creator_device_sha256
            .as_deref()
            .ok_or("restored_creator_device_required")?;
        check(
            hex_string(expected_device, 64),
            "invalid_restored_vault_binding",
        )?;
        let creator = serde_json::to_vec(device).map_err(|_| "restored_creator_mismatch")?;
        check(
            hex::encode(Sha256::digest(&creator)) == expected_device,
            "restored_creator_mismatch",
        )?;
        Ok(())
    }

    fn validate_restored_creator_device(
        restored: Option<&RestoredVault>,
        device: &str,
    ) -> Result<()> {
        if let Some(restored) = restored {
            verify_restored_creator_device(restored, device)?;
        }
        Ok(())
    }

    async fn validate_restored_account(
        rest: &CoincubeClient,
        restored: Option<&RestoredVault>,
    ) -> Result<()> {
        if let Some(restored) = restored {
            let owner = rest.get_user().await.map_err(rest_error)?;
            check(
                owner.id == restored.owner_user_id,
                "restored_account_mismatch",
            )?;
        }
        Ok(())
    }

    fn finalize_collected_transaction(
        chain: ChainId,
        psbt: &Psbt,
        merged: &Psbt,
        fingerprint: Fingerprint,
        expected_txid: &str,
    ) -> Result<Transaction> {
        let secp = secp256k1::Secp256k1::verification_only();
        for (index, signatures) in checked_signatures(chain, merged)?.iter().enumerate() {
            check(
                signatures.len() == 2
                    && signatures.keys().any(|key| {
                        psbt.inputs[index]
                            .bip32_derivation
                            .get(&key.inner)
                            .is_some_and(|(origin, _)| *origin == fingerprint)
                    }),
                "phone_signature_missing",
            )?;
        }
        let transaction = if chain.is_blake2b() {
            let unified = UnifiedPsbt::from_psbt(merged.clone()).map_err(|_| "invalid_psbt")?;
            let finalized = finalize_p2wsh_all_unified(&unified, &secp)
                .map_err(|_| "signatures_incomplete_or_invalid")?;
            check(
                finalized
                    .inputs
                    .iter()
                    .all(|input| input.unified_used == 2 && input.legacy_used == 0),
                "signature_chain_mismatch",
            )?;
            finalized.transaction
        } else {
            let mut finalized = merged.clone();
            finalized
                .finalize_mut(&secp)
                .map_err(|_| "signatures_incomplete_or_invalid")?;
            finalized
                .extract(&secp)
                .map_err(|_| "signature_verification_failed")?
        };
        check(
            transaction.compute_txid().to_string() == expected_txid,
            "transaction_intent_mismatch",
        )?;
        Ok(transaction)
    }

    async fn validate_abort_binding(
        rest: &CoincubeClient,
        input: &Input,
        device: &str,
    ) -> Result<()> {
        if let Some(binding) = &input.abort_binding {
            let user = rest.get_user().await.map_err(rest_error)?;
            check(user.id == binding.owner_user_id, "abort_account_mismatch")?;
            let creator = serde_json::to_vec(device).map_err(|_| "abort_creator_mismatch")?;
            check(
                hex::encode(Sha256::digest(&creator)) == binding.creator_identity,
                "abort_creator_mismatch",
            )?;
            check(
                hex::encode(Sha256::digest(private_read(&input.psbt_file)?)) == binding.psbt_sha256,
                "abort_psbt_mismatch",
            )?;
        }
        Ok(())
    }

    async fn execute(input: Input) -> Result<Value> {
        let chain = validate_input(&input)?;
        let (descriptor, psbt, fingerprint) = fixture(&input, chain)?;
        let descriptor_id = descriptor_id_fingerprint(&descriptor).to_string();
        let network_dir =
            CoincubeDirectory::new(input.profile_dir.clone()).network_directory(chain);
        // Validate private file mode and refuse replacement of missing/corrupt keys.
        let _ = private_read(&network_dir.path().join("connect_transport_key"))?;
        let _ = private_read(&network_dir.path().join("connect.json"))?;
        let key = DeviceTransportKey::load_existing_for_integration(&network_dir)
            .map_err(|_| "transport_key_unavailable")?;
        let cache = ConnectCache::from_file(&network_dir).map_err(|_| "connect_auth_required")?;
        let account = match &input.restored_vault {
            Some(restored) => {
                recovered_account(&cache, Path::new(&input.profile_dir), chain, restored)?
            }
            None => production_account(&cache, false)?,
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "clock_error")?
            .as_secs() as i64;
        check(
            account.tokens.expires_at > now + 30 && !account.tokens.access_token.is_empty(),
            "connect_auth_expired",
        )?;
        let device = account
            .device_id
            .as_ref()
            .filter(|s| !s.is_empty())
            .ok_or("connect_device_required")?;
        validate_restored_creator_device(input.restored_vault.as_ref(), device)?;
        // Set before constructing the REST client; never load a project .env.
        std::env::set_var("COINCUBE_API_URL", REST);
        let mut rest = CoincubeClient::new();
        rest.set_token(&account.tokens.access_token);
        validate_restored_account(&rest, input.restored_vault.as_ref()).await?;
        validate_abort_binding(&rest, &input, device).await?;
        if input.action == "cleanup_audit" {
            let owner = rest.get_user().await.map_err(rest_error)?;
            let channel = grpc::create_channel(GRPC)
                .await
                .map_err(|_| "connect_unavailable")?;
            let mut client = GrpcSessionClient::new(
                channel,
                AuthInterceptor::with_device_id(&account.tokens.access_token, device.clone()),
            );
            let pending = client.list_pending_sessions().await.map_err(rpc_error)?;
            let decrypt = client
                .list_pending_decrypt_requests()
                .await
                .map_err(rpc_error)?;
            return Ok(cleanup_inventory(&input, owner.id, &pending, &decrypt));
        }
        let cube = rest.get_cube(input.cube_id).await.map_err(rest_error)?;
        check(cube.network == input.network, "connect_cube_wrong_network")?;
        if let Some(restored) = &input.restored_vault {
            check(
                cube.id == input.cube_id
                    && cube.uuid == restored.cube_uuid
                    && cube.has_recovery_kit,
                "restored_cube_mismatch",
            )?;
        }
        let vault = rest
            .get_connect_vault(input.cube_id)
            .await
            .map_err(rest_error)?;
        check(
            vault.id.to_string() == input.vault_id
                && vault.cube_id == input.cube_id
                && vault.fingerprint == descriptor_id,
            "connect_vault_mismatch",
        )?;
        let channel = grpc::create_channel(GRPC)
            .await
            .map_err(|_| "connect_unavailable")?;
        let mut client = GrpcSessionClient::new(
            channel,
            AuthInterceptor::with_device_id(&account.tokens.access_token, device.clone()),
        );
        let mut output = json!({"ok":true,"action":input.action,"network":input.network,"txid":input.expected_txid,"descriptor_id":descriptor_id,"signature_count_min":1,"ready":false,"fee_sats":psbt.fee().map_err(|_| "invalid_fee")?.to_sat()});
        let response = client
            .resolve_signers(input.vault_id.clone())
            .await
            .map_err(rpc_error)?;
        let target = resolve_target(&input, chain, response)?;
        if input.action == "inspect" || input.action == "request" {
            if input.action == "inspect" {
                return Ok(output);
            }
            let pruned = descriptor
                .prune_bip32_derivs_last_avail(psbt)
                .map_err(|_| "invalid_spending_path")?;
            let wire = signing_wire_psbt(chain.is_blake2b(), pruned)
                .map_err(|_| "invalid_signing_wire")?;
            let seal = |bytes: &[u8]| -> Result<PayloadEnvelope> {
                let sealed = seal_to_device(&target.transport_pubkey, &input.request_id, bytes)
                    .map_err(|_| "payload_seal_failed")?;
                Ok(PayloadEnvelope {
                    device_id: target.device_id.clone(),
                    ephemeral_pubkey: sealed.ephemeral_pubkey,
                    nonce: sealed.nonce,
                    ciphertext: sealed.ciphertext,
                })
            };
            let request = CreateSigningSessionRequest {
                request_id: input.request_id.clone(),
                vault_id: input.vault_id.clone(),
                descriptor_id: descriptor_id.clone(),
                psbt_envelopes: vec![seal(&wire)?],
                descriptor_envelopes: vec![seal(descriptor.to_string().as_bytes())?],
                targets: vec![target.clone()],
                payload_scheme: PayloadScheme::EciesV1 as i32,
                note: request_note(&input),
                network: chain.api_str().into(),
                ttl: Some(prost_types::Duration {
                    seconds: 86400,
                    nanos: 0,
                }),
                ..Default::default()
            };
            let session = client
                .create_signing_session(request)
                .await
                .map_err(rpc_error)?;
            validate_session(&input, &session, &descriptor_id, device, &key, &target)?;
            check(
                (1..=6).contains(&session.status),
                "session_terminal_or_unknown",
            )?;
            output["session_id"] = json!(session.session_id);
            output["request_id"] = json!(input.request_id);
            output["status"] = json!(session.status);
            return Ok(output);
        }
        let session = client
            .get_signing_session(input.session_id.clone().ok_or("session_id_required")?)
            .await
            .map_err(rpc_error)?
            .session
            .ok_or("session_missing")?;
        if input.action == "cancel" {
            validate_session(&input, &session, &descriptor_id, device, &key, &target)?;
            let needs_cancel = cancellation_state(&session, false)?;
            if needs_cancel {
                client
                    .cancel_signing_session(
                        session.session_id.clone(),
                        "qa_interrupted_pin_attempt".into(),
                    )
                    .await
                    .map_err(rpc_error)?;
            }
            // A successful mutation response is not terminal evidence. A raced
            // signature or changed binding must never release a credential.
            let terminal = client
                .get_signing_session(session.session_id.clone())
                .await
                .map_err(rpc_error)?
                .session
                .ok_or("session_missing")?;
            validate_session(&input, &terminal, &descriptor_id, device, &key, &target)?;
            cancellation_state(&terminal, true)?;
            output["cancelled"] = json!(true);
            output["owner_user_id"] = json!(
                input
                    .abort_binding
                    .as_ref()
                    .ok_or("abort_binding_required")?
                    .owner_user_id
            );
            output["session_id"] = json!(terminal.session_id);
            output["request_id"] = json!(input.request_id);
            output["status"] = json!(terminal.status);
            output["submitted_signature_count"] = json!(0);
            output["descriptor_id"] = json!(descriptor_id);
            output["creator_device_id"] = json!(device);
            output["target_device_id"] = json!(target.device_id);
            output["target_key_id"] = json!(input.target_key_id);
            output["target_fingerprint"] = json!(input.target_fingerprint);
            return Ok(output);
        }
        let progress =
            collection_progress(&input, &session, &descriptor_id, device, &key, &target)?;
        output["status"] = progress["status"].clone();
        output["submitted_signature_count"] = progress["submitted_signature_count"].clone();
        if session.submitted_signatures.is_empty() {
            check(
                session.status != SessionStatus::Completed as i32,
                "completed_without_signature",
            )?;
            return Ok(output);
        }
        let merged =
            merge_returned_signatures(&input, chain, &session, device, &key, &psbt, fingerprint)?;
        let transaction = finalize_collected_transaction(
            chain,
            &psbt,
            &merged,
            fingerprint,
            &input.expected_txid,
        )?;
        atomic_private_write(
            input
                .output_psbt_file
                .as_ref()
                .ok_or("output_file_required")?,
            &merged.to_string(),
        )?;
        output["signature_count_min"] = json!(2);
        if input.restored_vault.is_some() {
            output["raw_transaction"] = json!(consensus::encode::serialize_hex(&transaction));
        }
        output["ready"] = json!(true);
        Ok(output)
    }

    pub fn main() -> Result<Value> {
        let mut data = String::new();
        std::io::stdin()
            .take(32_769)
            .read_to_string(&mut data)
            .map_err(|_| "invalid_input")?;
        check(data.len() <= 32_768, "input_too_large")?;
        let input: Input = serde_json::from_str(&data).map_err(|_| "invalid_input")?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| "runtime_unavailable")?;
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(45), execute(input))
                .await
                .map_err(|_| "connect_timeout")?
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        struct TempDir(PathBuf);
        impl TempDir {
            fn new() -> Self {
                let path = std::env::temp_dir().join(format!(
                    "testnet4-native-test-{:016x}",
                    rand::random::<u64>()
                ));
                fs::create_dir(&path).unwrap();
                Self(path)
            }
        }
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        fn input() -> Input {
            serde_json::from_value(json!({"action":"inspect","network":"testnet4","profile_dir":"/private/fixture","psbt_file":"/private/draft.psbt","descriptor_file":"/private/descriptor","expected_txid":"ab".repeat(32),"cube_id":1,"vault_id":"1","target_key_id":"2","target_fingerprint":"12345678","request_id":"12345678-1234-4234-8234-123456789abc"})).unwrap()
        }

        #[test]
        fn restored_vault_requires_and_verifies_desktop_device_binding_without_network() {
            let mut request: Input = serde_json::from_value(json!({
                "action": "inspect",
                "network": "testnet4",
                "profile_dir": "/private/nonexistent",
                "psbt_file": "/private/draft.psbt",
                "descriptor_file": "/private/descriptor",
                "expected_txid": "ab".repeat(32),
                "cube_id": 1,
                "vault_id": "1",
                "target_key_id": "2",
                "target_fingerprint": "12345678",
                "request_id": "12345678-1234-4234-8234-123456789abc",
                "restored_vault": {
                    "cube_uuid": "94bb0e10-88bc-4b21-868f-7c3e4413c971",
                    "master_fingerprint": "87654321",
                    "descriptor_sha256": "cd".repeat(32),
                    "target_device_id": "qa-phone",
                    "owner_user_id": 9,
                    "psbt_sha256": "ef".repeat(32)
                }
            }))
            .unwrap();
            assert_eq!(
                validate_input(&request),
                Err("restored_creator_device_required")
            );
            assert_eq!(
                verify_restored_creator_device(
                    request.restored_vault.as_ref().unwrap(),
                    "fixture-device"
                ),
                Err("restored_creator_device_required")
            );

            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let missing_null: Input = serde_json::from_value(json!({
                "action": "inspect",
                "network": "testnet4",
                "profile_dir": "/private/nonexistent",
                "psbt_file": "/private/draft.psbt",
                "descriptor_file": "/private/descriptor",
                "expected_txid": "ab".repeat(32),
                "cube_id": 1,
                "vault_id": "1",
                "target_key_id": "2",
                "target_fingerprint": "12345678",
                "request_id": "12345678-1234-4234-8234-123456789abc",
                "restored_vault": {
                    "cube_uuid": "94bb0e10-88bc-4b21-868f-7c3e4413c971",
                    "master_fingerprint": "87654321",
                    "descriptor_sha256": "cd".repeat(32),
                    "target_device_id": "qa-phone",
                    "creator_device_sha256": null,
                    "owner_user_id": 9,
                    "psbt_sha256": "ef".repeat(32)
                }
            }))
            .unwrap();
            assert_eq!(
                runtime.block_on(execute(missing_null)),
                Err("restored_creator_device_required")
            );

            let restored = request.restored_vault.as_mut().unwrap();
            restored.creator_device_sha256 = Some("not-a-digest".into());
            assert_eq!(
                validate_input(&request),
                Err("invalid_restored_vault_binding")
            );
            assert_eq!(
                verify_restored_creator_device(
                    request.restored_vault.as_ref().unwrap(),
                    "fixture-device"
                ),
                Err("invalid_restored_vault_binding")
            );

            let restored = request.restored_vault.as_mut().unwrap();
            restored.creator_device_sha256 = Some("00".repeat(32));
            assert!(validate_input(&request).is_ok());
            assert_eq!(
                verify_restored_creator_device(
                    request.restored_vault.as_ref().unwrap(),
                    "fixture-device"
                ),
                Err("restored_creator_mismatch")
            );

            let expected = hex::encode(Sha256::digest(
                serde_json::to_vec("fixture-device").unwrap(),
            ));
            request
                .restored_vault
                .as_mut()
                .unwrap()
                .creator_device_sha256 = Some(expected);
            assert!(validate_input(&request).is_ok());
            assert!(verify_restored_creator_device(
                request.restored_vault.as_ref().unwrap(),
                "fixture-device"
            )
            .is_ok());
        }

        #[test]
        fn production_bridge_requires_an_explicit_production_issuer_for_recovered_profiles() {
            let mut cache: ConnectCache = serde_json::from_value(json!({
                "active_email": "fixture@example.test",
                "accounts": [{
                    "email": "fixture@example.test",
                    "device_id": "fixture-device",
                    "api_base_url": "https://foreign.example.test",
                    "tokens": {"access_token": "fixture", "refresh_token": "", "expires_at": 1}
                }]
            }))
            .unwrap();
            for recovered in [false, true] {
                assert!(matches!(
                    production_account(&cache, recovered),
                    Err("connect_wrong_issuer")
                ));
            }
            cache.accounts[0].api_base_url = None;
            assert!(production_account(&cache, false).is_ok());
            assert!(matches!(
                production_account(&cache, true),
                Err("connect_wrong_issuer")
            ));
            cache.accounts[0].api_base_url = Some(REST.to_owned());
            assert!(production_account(&cache, true).is_ok());
        }

        #[test]
        fn recovered_bridge_rechecks_issuer_receipt_for_the_current_token() {
            let dir = TempDir::new();
            let chain = ChainId::BitcoinBlake2bTestnet4;
            let mut cache: ConnectCache = serde_json::from_value(json!({
                "active_email": "fixture@example.test",
                "accounts": [{
                    "email": "fixture@example.test",
                    "device_id": "fixture-device",
                    "tokens": {"access_token": "fixture", "refresh_token": "", "expires_at": 1}
                }]
            }))
            .unwrap();
            let token_hash = hex::encode(Sha256::digest(b"fixture"));
            let receipt = json!({
                "version": 1, "chain": chain.api_str(), "origin": REST, "token_sha256": token_hash,
            })
            .to_string();
            atomic_private_write(
                &dir.0.join(format!("qa-connect-issuer-{token_hash}.json")),
                &receipt,
            )
            .unwrap();
            let mut restored: RestoredVault = serde_json::from_value(json!({
                "cube_uuid": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                "master_fingerprint": "12345678",
                "descriptor_sha256": "a".repeat(64),
                "target_device_id": "fixture-device",
                "owner_user_id": 42,
                "psbt_sha256": "b".repeat(64),
                "connect_issuer_receipt_sha256": hex::encode(Sha256::digest(receipt.as_bytes())),
            }))
            .unwrap();

            assert!(recovered_account(&cache, &dir.0, chain, &restored).is_ok());
            assert!(recovered_account(&cache, &dir.0, ChainId::Testnet4, &restored).is_err());
            cache.accounts[0].api_base_url = Some("https://foreign.example.test".to_owned());
            assert!(recovered_account(&cache, &dir.0, chain, &restored).is_err());
            cache.accounts[0].api_base_url = None;
            restored.connect_issuer_receipt_sha256 = Some("f".repeat(64));
            assert!(recovered_account(&cache, &dir.0, chain, &restored).is_err());
        }

        #[test]
        fn cleanup_inventory_retains_all_active_references_without_payloads() {
            let mut request = input();
            request.action = "cleanup_audit".into();
            assert!(validate_input(&request).is_ok());
            let sessions = ListPendingSessionsResponse {
                sessions: vec![SigningSession {
                    vault_id: "42".into(),
                    psbt: b"private opaque payload".to_vec(),
                    targets: vec![SignerTarget {
                        key_id: "7".into(),
                        device_id: "private-device".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
            };
            let decrypt = ListPendingDecryptRequestsResponse {
                requests: vec![DecryptRequestedEvent {
                    cube_id: "99".into(),
                    ephemeral_pubkey: b"opaque key".to_vec(),
                    ..Default::default()
                }],
            };
            let value = cleanup_inventory(&request, 5, &sessions, &decrypt);
            assert_eq!(
                value["sessions"],
                json!([{"vault_id":"42", "key_ids":["7"]}])
            );
            assert_eq!(value["decrypt_cubes"], json!(["99"]));
            assert_eq!(value["owner_user_id"], 5);
            assert!(!value.to_string().contains("private"));
            assert!(!value.to_string().contains("opaque"));
            assert!(value.get("psbt").is_none());
        }

        #[test]
        fn refuses_other_chains_and_invalid_checkpoint_identity_before_io() {
            let mut fixture = input();
            assert!(validate_input(&fixture).is_ok());
            fixture.network = "bitcoin".into();
            assert_eq!(validate_input(&fixture), Err("wrong_network"));
            fixture.network = "testnet4".into();
            fixture.request_id = "new-every-run".into();
            assert_eq!(validate_input(&fixture), Err("invalid_request_id"));
        }

        #[test]
        fn collection_requires_exact_session_and_separate_output() {
            let mut fixture = input();
            fixture.action = "collect".into();
            assert_eq!(validate_input(&fixture), Err("session_id_required"));
            fixture.session_id = Some("test-session".into());
            fixture.output_psbt_file = Some(fixture.psbt_file.clone());
            assert_eq!(validate_input(&fixture), Err("output_file_required"));
            fixture.output_psbt_file = Some(PathBuf::from("/private/signed.psbt"));
            assert!(validate_input(&fixture).is_ok());
        }

        #[test]
        fn cancellation_requires_authorization_and_exact_session() {
            let mut fixture = input();
            fixture.action = "cancel".into();
            assert_eq!(validate_input(&fixture), Err("session_id_required"));
            fixture.session_id = Some("session".into());
            assert_eq!(
                validate_input(&fixture),
                Err("abort_authorization_required")
            );
            fixture.authorize_abort = Some("owner QA instruction".into());
            assert_eq!(validate_input(&fixture), Err("abort_binding_required"));
            fixture.abort_binding = Some(AbortBinding {
                owner_user_id: 1,
                creator_identity: "ab".repeat(32),
                psbt_sha256: "cd".repeat(32),
            });
            assert!(validate_input(&fixture).is_ok());
            fixture.action = "inspect".into();
            assert_eq!(
                validate_input(&fixture),
                Err("unexpected_abort_authorization")
            );
        }

        #[test]
        fn cancellation_never_accepts_signature_races_or_other_terminal_states() {
            for status in 0..=11 {
                let mut session = SigningSession {
                    status,
                    ..Default::default()
                };
                assert_eq!(
                    cancellation_state(&session, false).is_ok(),
                    (1..=4).contains(&status) || status == 8
                );
                assert_eq!(cancellation_state(&session, true).is_ok(), status == 8);
                session.submitted_signatures.push(Default::default());
                assert_eq!(
                    cancellation_state(&session, false),
                    Err("abort_signature_present")
                );
                assert_eq!(
                    cancellation_state(&session, true),
                    Err("abort_signature_present")
                );
            }
        }

        #[test]
        fn rpc_errors_never_expose_server_messages() {
            assert_eq!(
                rpc_error(tonic::Status::unauthenticated("secret-test-token")),
                "connect_auth_required"
            );
            assert_eq!(
                rpc_error(tonic::Status::internal("private wallet payload")),
                "connect_rpc_refused"
            );
        }

        #[test]
        fn existing_transport_loader_never_mints_or_replaces_a_key() {
            let dir = TempDir::new();
            let network = coincube_gui::dir::NetworkDirectory::new(dir.0.clone());
            let path = dir.0.join("connect_transport_key");
            assert!(DeviceTransportKey::load_existing_for_integration(&network).is_err());
            assert!(!path.exists());
            fs::write(&path, "corrupt").unwrap();
            assert!(DeviceTransportKey::load_existing_for_integration(&network).is_err());
            assert_eq!(fs::read_to_string(&path).unwrap(), "corrupt");
        }

        #[test]
        fn session_must_match_checkpoint_chain_device_note_and_target() {
            let request = input();
            let dir = TempDir::new();
            let network = coincube_gui::dir::NetworkDirectory::new(dir.0.clone());
            let key = DeviceTransportKey::load_or_create(&network).unwrap();
            let target = SignerTarget {
                device_id: "phone-fixture".into(),
                key_id: request.target_key_id.clone(),
                key_fingerprint: request.target_fingerprint.clone(),
                transport_pubkey: key.public_key().to_vec(),
                ..Default::default()
            };
            let mut session = SigningSession {
                session_id: "session-fixture".into(),
                request_id: request.request_id.clone(),
                vault_id: request.vault_id.clone(),
                descriptor_id: "12345678".into(),
                created_by_device_id: "desktop-fixture".into(),
                note: format!("Testnet4 QA {}", request.request_id),
                network: "testnet4".into(),
                creator_transport_pubkey: key.public_key().to_vec(),
                targets: vec![target.clone()],
                payload_scheme: PayloadScheme::EciesV1 as i32,
                ..Default::default()
            };
            // The API deliberately omits target keys from session responses.
            session.targets[0].transport_pubkey.clear();
            assert!(validate_session(
                &request,
                &session,
                "12345678",
                "desktop-fixture",
                &key,
                &target
            )
            .is_ok());
            let mut collect = input();
            collect.action = "collect".into();
            collect.session_id = Some(session.session_id.clone());
            session.status = SessionStatus::Viewed as i32;
            let progress = collection_progress(
                &collect,
                &session,
                "12345678",
                "desktop-fixture",
                &key,
                &target,
            )
            .unwrap();
            assert_eq!(progress["submitted_signature_count"], 0);
            assert_eq!(progress["status"], SessionStatus::Viewed as i32);
            session.submitted_signatures.push(Default::default());
            let progress = collection_progress(
                &collect,
                &session,
                "12345678",
                "desktop-fixture",
                &key,
                &target,
            )
            .unwrap();
            assert_eq!(progress["submitted_signature_count"], 1);
            collect.session_id = Some("other-session".into());
            assert_eq!(
                collection_progress(
                    &collect,
                    &session,
                    "12345678",
                    "desktop-fixture",
                    &key,
                    &target
                ),
                Err("session_binding_mismatch")
            );
            collect.session_id = Some(session.session_id.clone());
            session.targets[0].key_id = "other-key".into();
            assert_eq!(
                collection_progress(
                    &collect,
                    &session,
                    "12345678",
                    "desktop-fixture",
                    &key,
                    &target
                ),
                Err("session_target_mismatch")
            );
            session.targets[0] = target.clone();
            session.network = "bitcoin".into();
            assert_eq!(
                validate_session(
                    &request,
                    &session,
                    "12345678",
                    "desktop-fixture",
                    &key,
                    &target
                ),
                Err("session_binding_mismatch")
            );
            session.network = "testnet4".into();
            session.targets[0].device_id = "other-phone".into();
            assert_eq!(
                validate_session(
                    &request,
                    &session,
                    "12345678",
                    "desktop-fixture",
                    &key,
                    &target
                ),
                Err("session_target_mismatch")
            );
            session.targets[0] = target.clone();
            session.note.clear();
            assert_eq!(
                validate_session(
                    &request,
                    &session,
                    "12345678",
                    "desktop-fixture",
                    &key,
                    &target
                ),
                Err("session_binding_mismatch")
            );
        }

        #[test]
        fn valid_prepared_fixture_is_accepted_but_forged_prevout_is_refused() {
            use coincube_core::miniscript::{
                bitcoin::{
                    self, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
                },
                descriptor::DescriptorPublicKey,
            };
            use coincube_core::{descriptors::CoincubePolicy, signer::MasterSigner};
            let secp = secp256k1::Secp256k1::new();
            let signers: Vec<_> = (0..3)
                .map(|_| MasterSigner::generate(Network::Testnet4).unwrap())
                .collect();
            let key = |i: usize, branches: &str| {
                DescriptorPublicKey::from_str(&format!(
                    "[{}]{}/<{}>/*",
                    signers[i].fingerprint(&secp),
                    signers[i].xpub_at(&bitcoin::bip32::DerivationPath::master(), &secp),
                    branches
                ))
                .unwrap()
            };
            let descriptor = CoincubeDescriptor::new(
                CoincubePolicy::new_legacy(
                    PathInfo::Multi(2, vec![key(0, "0;1"), key(1, "0;1"), key(2, "0;1")]),
                    vec![(65535, PathInfo::Single(key(2, "2;3")))]
                        .into_iter()
                        .collect(),
                )
                .unwrap(),
            );
            let derived = descriptor.receive_descriptor().derive(
                bitcoin::bip32::ChildNumber::from_normal_idx(0).unwrap(),
                &secp,
            );
            let previous = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::default(),
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(20_000),
                    script_pubkey: derived.script_pubkey(),
                }],
            };
            let spending = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(previous.compute_txid(), 0),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::default(),
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(19_000),
                    script_pubkey: derived.script_pubkey(),
                }],
            };
            let mut psbt = Psbt::from_unsigned_tx(spending).unwrap();
            derived.update_psbt_in(&mut psbt.inputs[0]);
            psbt.inputs[0].witness_utxo = Some(previous.output[0].clone());
            psbt.inputs[0].non_witness_utxo = Some(previous);
            let signed = signers[0].sign_psbt(psbt.clone(), &secp).unwrap();
            let dir = TempDir::new();
            let mut request = input();
            request.expected_txid = signed.unsigned_tx.compute_txid().to_string();
            request.target_fingerprint = signers[1].fingerprint(&secp).to_string();
            request.psbt_file = dir.0.join("draft.psbt");
            request.descriptor_file = dir.0.join("descriptor");
            atomic_private_write(&request.psbt_file, &signed.to_string()).unwrap();
            atomic_private_write(&request.descriptor_file, &descriptor.to_string()).unwrap();
            assert!(fixture(&request, ChainId::Testnet4).is_ok());

            let mut different_sequences = psbt.clone();
            let mut second = different_sequences.unsigned_tx.input[0].clone();
            let mut second_map = psbt.inputs[0].clone();
            let previous = second_map.non_witness_utxo.as_mut().unwrap();
            previous.version = bitcoin::transaction::Version::ONE;
            second.previous_output.txid = previous.compute_txid();
            second.sequence = Sequence::MAX;
            different_sequences.unsigned_tx.input.push(second);
            different_sequences.inputs.push(second_map);
            let legacy_different_sequences = signers[0]
                .sign_psbt(different_sequences.clone(), &secp)
                .unwrap();
            let mut inconsistent = input();
            inconsistent.expected_txid = legacy_different_sequences
                .unsigned_tx
                .compute_txid()
                .to_string();
            inconsistent.target_fingerprint = request.target_fingerprint.clone();
            inconsistent.psbt_file = dir.0.join("inconsistent.psbt");
            inconsistent.descriptor_file = request.descriptor_file.clone();
            atomic_private_write(
                &inconsistent.psbt_file,
                &legacy_different_sequences.to_string(),
            )
            .unwrap();
            assert!(matches!(
                fixture(&inconsistent, ChainId::Testnet4),
                Err("inconsistent_signature_progress")
            ));

            atomic_private_write(&request.psbt_file, &psbt.to_string()).unwrap();
            assert!(matches!(
                fixture(&request, ChainId::Testnet4),
                Err("expected_one_local_signature")
            ));
            let mut forged = signed;
            forged.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::from_sat(30_000);
            atomic_private_write(&request.psbt_file, &forged.to_string()).unwrap();
            assert!(matches!(
                fixture(&request, ChainId::Testnet4),
                Err("prevout_mismatch")
            ));

            request.network = ChainId::BitcoinBlake2bTestnet4.api_str().into();
            assert_eq!(
                validate_input(&request),
                Err("restored_vault_binding_required")
            );
            let unified = coincube_core::unified_signing::sign_p2wsh_all_unified(
                &signers[0],
                &UnifiedPsbt::from_psbt(psbt).unwrap(),
                &secp,
            )
            .unwrap();
            request.restored_vault = Some(RestoredVault {
                creator_device_sha256: None,
                connect_issuer_receipt_sha256: None,
                cube_uuid: "94bb0e10-88bc-4b21-868f-7c3e4413c971".into(),
                master_fingerprint: signers[0].fingerprint(&secp),
                descriptor_sha256: hex::encode(Sha256::digest(descriptor.to_string().as_bytes())),
                target_device_id: "qa-phone".into(),
                owner_user_id: 9,
                psbt_sha256: hex::encode(Sha256::digest(unified.psbt().serialize())),
            });
            assert_eq!(
                validate_input(&request),
                Err("restored_creator_device_required")
            );
            request
                .restored_vault
                .as_mut()
                .unwrap()
                .creator_device_sha256 = Some(hex::encode(Sha256::digest(
                serde_json::to_vec("fixture-device").unwrap(),
            )));
            let chain = validate_input(&request).unwrap();
            request.action = "cleanup_audit".into();
            assert_eq!(
                validate_input(&request),
                Err("cleanup_audit_requires_testnet4")
            );
            request.action = "inspect".into();
            let mut resolution = ResolveSignersResponse {
                network: chain.api_str().into(),
                targets: vec![SignerTarget {
                    device_id: "qa-phone".into(),
                    key_id: request.target_key_id.clone(),
                    key_fingerprint: request.target_fingerprint.clone(),
                    transport_pubkey: vec![2; 33],
                    capabilities: vec!["chain-identity-v1".into(), "btcb2-unified-v2".into()],
                }],
                ..Default::default()
            };
            assert!(resolve_target(&request, chain, resolution.clone()).is_ok());
            resolution.targets[0].device_id = "other-phone".into();
            assert_eq!(
                resolve_target(&request, chain, resolution.clone()),
                Err("restored_target_device_mismatch")
            );
            for network in ["", "testnet4"] {
                resolution.network = network.into();
                assert_eq!(
                    resolve_target(&request, chain, resolution.clone()),
                    Err("resolved_vault_network_mismatch")
                );
            }
            atomic_private_write(&request.psbt_file, &unified.psbt().to_string()).unwrap();
            assert!(fixture(&request, chain).is_ok());
            assert!(matches!(
                fixture(&request, ChainId::Testnet4),
                Err("signature_chain_mismatch")
            ));

            let wireless = signing_wire_psbt(true, unified.psbt().clone()).unwrap();
            let on_phone =
                UnifiedPsbt::from_psbt(returned_wire_psbt(true, &wireless).unwrap()).unwrap();
            let signed = coincube_core::unified_signing::sign_p2wsh_all_unified(
                &signers[1],
                &on_phone,
                &secp,
            )
            .unwrap();
            let returned = returned_wire_psbt(
                true,
                &signing_wire_psbt(true, signed.psbt().clone()).unwrap(),
            )
            .unwrap();
            let mut merged = unified.psbt().clone();
            merge_testnet4_integration_signatures(chain, &mut merged, &returned).unwrap();
            let finalized =
                finalize_p2wsh_all_unified(&UnifiedPsbt::from_psbt(merged).unwrap(), &secp)
                    .unwrap();
            assert_eq!(
                finalized.transaction.compute_txid().to_string(),
                request.expected_txid
            );
            assert_eq!(finalized.inputs[0].unified_used, 2);
            assert_eq!(finalized.inputs[0].legacy_used, 0);

            request.restored_vault.as_mut().unwrap().psbt_sha256 = "ab".repeat(32);
            assert!(matches!(
                fixture(&request, chain),
                Err("restored_psbt_mismatch")
            ));

            let unified_different_sequences =
                coincube_core::unified_signing::sign_p2wsh_all_unified(
                    &signers[0],
                    &UnifiedPsbt::from_psbt(different_sequences).unwrap(),
                    &secp,
                )
                .unwrap();
            let psbt = unified_different_sequences.psbt();
            request.expected_txid = psbt.unsigned_tx.compute_txid().to_string();
            request.restored_vault.as_mut().unwrap().psbt_sha256 =
                hex::encode(Sha256::digest(psbt.serialize()));
            atomic_private_write(&request.psbt_file, &psbt.to_string()).unwrap();
            assert!(matches!(
                fixture(&request, chain),
                Err("inconsistent_signature_progress")
            ));
        }
    }
}
