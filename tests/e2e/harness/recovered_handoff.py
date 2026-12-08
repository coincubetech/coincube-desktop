"""Sign the same two fully verified Desktop recovery exports over Android USB."""
import base64
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import re
import time
import uuid

from . import gui_recovery, native_recovery, two_chain_broadcast
from .android_phone import admit_android, attach_android
from .clients import Native, REST, assert_transaction, http
from .gui_verify import decode_export, verify_export
from .onboarding import Onboarding
from .provisioning import Provision, phone_state_root, validate_config
from .recovered_route import validate_route
from .secrets import SecretStore
from .sponsor import p2wsh_script
from .state import Blocked, Failed, Journal, atomic_write, digest, private_read
from .strict import StrictPolicy


def require(condition, code):
    if not condition:
        raise Failed("RECOVERED_" + code, "Recovered Vault acceptance failed: " + code)


def recovered_case(journal, config, chain):
    artifacts = journal.data["artifacts"]
    require(artifacts.get("pending_action") is None, "GUI_UNCERTAIN")
    runtime = artifacts.get("runtime", {})
    require(runtime.get("offline_selftest") is False and runtime.get("revision") == config["revision"]
            and all(journal.data["stages"].get(chain + ":" + stage, {}).get("status") == "passed"
                    for stage in gui_recovery.STAGES), "GUI_INCOMPLETE")
    case = artifacts.get(chain, {})
    directory = journal.directory / chain
    require(not directory.is_symlink() and not (directory / "restored").is_symlink(), "PROFILE_PATH")
    identity = gui_recovery.read_identity(directory / "reopened-identity.json", chain)
    require(case.get("identity") == identity
            and case.get("acceptance") == {"kind": "real_gui_prebroadcast", "chain": chain, "broadcast": False,
                                           "identity_sha256": digest(identity), "signature_proof": case.get("signature_proof")}, "GUI_IDENTITY")
    route = case.get("connect_route")
    if route is None:
        raise Blocked("GUI_RECOVERY_HANDOFF_UNAVAILABLE", "The protected Desktop session did not bind a Pixel signer to this restored Vault.")
    route = validate_route(route, identity)
    for stage in ("create", "sign_export"):
        receipt = case.get(stage + "_receipt", {})
        require(receipt.get("connect_route") == route and receipt.get("evidence_source") == "live_cua"
                and receipt.get("chain") == chain and receipt.get("stage") == stage
                and receipt.get("session") == runtime["session"] and receipt.get("scope") == runtime["scope"], "GUI_ROUTE")
    export = case["sign_export_receipt"]
    require(export.get("partial_signature_visible") is True and export.get("ready_visible") is False
            and export.get("broadcast_clicked") is False, "GUI_PARTIAL")
    content = private_read(directory / "gui-signed.psbt")
    require(hashlib.sha256(content).hexdigest() == case.get("export_sha256"), "GUI_EXPORT")
    funding = case["funding"]
    derivation = case.get("derivation")
    require(type(derivation) is dict and set(derivation) == {"receive_index", "change_index"}, "GUI_DERIVATION")
    manifest = {**identity, **derivation, "funding": funding,
                "maximum_fee_sats": config["maximum_fee_sats"], "broadcast": False}
    proof = verify_export(content, manifest)
    require(proof == case.get("signature_proof"), "GUI_SIGNATURE")
    issuer_receipt = case.get("connect_issuer_receipt_sha256")
    if issuer_receipt is not None:
        require(type(issuer_receipt) is str and re.fullmatch(r"[0-9a-f]{64}", issuer_receipt), "DESKTOP_ISSUER")
        manifest["connect_issuer_receipt_sha256"] = issuer_receipt
    return route, manifest, proof, directory / "restored", decode_export(content)


def desktop_account(profile, route, config, issuer_receipt_sha256=None):
    cache = json.loads(private_read(profile / route["chain"] / "connect.json"))
    accounts = [account for account in cache["accounts"] if account["email"] == cache.get("active_email")]
    require(len(accounts) == 1 and accounts[0]["email"].casefold() == config["account_email"].casefold(), "DESKTOP_EMAIL")
    account = accounts[0]
    # A null issuer means the API configured in the process which saved this
    # cache. It does not establish where the restored credential was issued.
    token = account["tokens"]["access_token"]
    require(isinstance(token, str) and token, "DESKTOP_ISSUER")
    if account.get("api_base_url") != REST:
        require(account.get("api_base_url") is None and type(issuer_receipt_sha256) is str
                and re.fullmatch(r"[0-9a-f]{64}", issuer_receipt_sha256), "DESKTOP_ISSUER")
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        raw = private_read(profile / f"qa-connect-issuer-{token_hash}.json")
        require(hashlib.sha256(raw).hexdigest() == issuer_receipt_sha256, "DESKTOP_ISSUER")
        receipt = json.loads(raw)
        require(type(receipt) is dict and type(receipt.get("version")) is int and receipt == {
            "version": 1, "chain": route["chain"], "origin": REST, "token_sha256": token_hash,
        }, "DESKTOP_ISSUER")
    require(isinstance(account.get("device_id"), str) and account["device_id"], "DESKTOP_DEVICE")
    headers = {"Authorization": "Bearer " + token}
    owner = json.loads(http(REST + "/api/v1/user", headers=headers))
    require(owner.get("id") == route["owner_user_id"], "CONNECT_OWNER")
    cubes = json.loads(http(REST + "/api/v1/connect/cubes", headers=headers))
    shared = json.loads(http(REST + "/api/v1/connect/cubes/shared-with-me", headers=headers))
    require(all(rows.get("success") is True and isinstance(rows.get("data"), list)
                for rows in (cubes, shared)), "CONNECT_CUBE_INVENTORY")
    inventory = cubes["data"] + shared["data"]
    require(all(isinstance(cube, dict) and type(cube.get("id")) is int and cube["id"] > 0
                and isinstance(cube.get("uuid"), str)
                and isinstance(cube.get("name"), str) and re.fullmatch(r"[ -~]{1,64}", cube["name"])
                and cube["name"] == " ".join(cube["name"].split()) for cube in inventory)
            and len({cube["id"] for cube in inventory}) == len(inventory), "CONNECT_CUBE_LABELS")
    matches = [cube for cube in cubes["data"] if cube["name"] == route["cube_name"]]
    require(len(matches) == 1 and not any(cube.get("name") == route["cube_name"] for cube in shared["data"])
            and all(matches[0].get(k) == v for k, v in {
                "id": route["cube_id"], "uuid": route["cube_uuid"], "userId": route["owner_user_id"],
                "network": route["chain"], "status": "active"}.items()), "CONNECT_CUBE")
    return digest({"email": account["email"].casefold(), "user_id": owner["id"]}), digest(account["device_id"])


def prepare_intent(node, chain, manifest, proof, *, check_unspent):
    if check_unspent:
        two_chain_broadcast.verify_funding(node, chain, manifest["funding"], proof["funding_script"])
    decoded = two_chain_broadcast._core(node).call("decoderawtransaction", proof["unsigned_tx"])
    require(len(decoded["vout"]) == 1, "OUTPUT_COUNT")
    address = decoded["vout"][0]["scriptPubKey"].get("address", "")
    try:
        script = p2wsh_script(address)
    except ValueError:
        raise Failed("RECOVERED_OUTPUT_SCRIPT", "The recovered Vault destination is not a valid Testnet4 address.") from None
    require(script == proof["output_script"], "OUTPUT_SCRIPT")
    funding = manifest["funding"]
    intent = {"txid": proof["txid"], "inputs": [f'{funding["txid"]}:{funding["vout"]}'],
              "outputs": [{"address": address, "sats": proof["output_sats"]}],
              "maximum_fee_sats": manifest["maximum_fee_sats"]}
    assert_transaction(decoded, intent)
    return intent


def native_binaries(config):
    source = {key: config[key] for key in ("version", "checkout", "revision")}
    provision, signing, _ = native_recovery.legacy_tools(source, native_recovery.source(source))
    return provision, signing


def case_journal(directory, config, node, case):
    route, _, proof, profile, _ = case
    binding = {"route": route, "proof": proof, "profile": str(profile),
               "android": config["android"], "node": node}
    return Journal(directory, binding)


def readback(journal, node, case, deadline):
    route, manifest, proof, _, _ = case
    chain, fee = route["chain"], proof["fee_sats"]
    strict = StrictPolicy(journal)
    artifacts = strict.artifacts
    require(two_chain_broadcast._receipt_key(chain, "dispatch") in artifacts, "NO_DISPATCH")
    raw = private_read(journal.directory / f"{chain}-signed.hex").decode("ascii")
    require(len(raw) % 2 == 0 and re.fullmatch(r"[0-9a-f]+", raw), "FINAL_BYTES")
    signed = artifacts.get("signed_approval", {})
    require(signed == {"request": artifacts.get("strict_request"), "pin": artifacts.get("strict_pin_input"),
                       "raw_sha256": hashlib.sha256(bytes.fromhex(raw)).hexdigest()}
            and signed["request"] is not None and signed["pin"] is not None, "SIGNED_READBACK")
    intent = prepare_intent(node, chain, manifest, proof, check_unspent=False)
    until = time.monotonic() + deadline
    while True:
        try:
            result = two_chain_broadcast.verify(journal, node, chain, raw, intent, fee)
            strict.pin("verified", result)
            return result
        except Blocked as error:
            remaining = until - time.monotonic()
            if error.code != "TESTNET_PUBLIC_PROPAGATION" or remaining <= 0:
                raise
            time.sleep(min(2, remaining))
            if time.monotonic() >= until:
                raise


def dispatch_case(stack, directory, config, node, case, gui_config, deadline):
    route, manifest, proof, profile, content = case
    chain, fee = route["chain"], proof["fee_sats"]
    journal = case_journal(directory, config, node, case)
    stack.callback(journal.close)
    strict = StrictPolicy(journal)
    artifacts = strict.artifacts
    broadcast_key = two_chain_broadcast._receipt_key(chain, "dispatch")
    if broadcast_key in artifacts:
        return

    intent = prepare_intent(node, chain, manifest, proof, check_unspent=True)
    binaries = native_binaries(gui_config)
    issuer_receipt = manifest.get("connect_issuer_receipt_sha256")
    account, desktop = desktop_account(profile, route, config, issuer_receipt)
    phone = stack.enter_context(attach_android(config["android"], strict, network=chain,
                                               expected_device=route["target_usb_device"]))
    require(phone.device_digest == route["target_usb_device"], "PIXEL_DEVICE")
    strict.account(account)
    phone_dir = phone_state_root(config) / account
    private_read(phone_dir / "checkpoint.json")
    phone_journal = Journal(phone_dir, {"account": account, "device": phone.device_digest})
    stack.callback(phone_journal.close)
    credential_id = str(uuid.uuid5(uuid.NAMESPACE_URL, "coincube-phone/" + account + "/" + phone.device_digest))
    store = SecretStore(Provision(binaries[0], phone_dir, phone_dir, credential_id), phone_dir / "phone-secrets.keychain.json")
    onboarding = Onboarding(phone, store, account, deadline)
    credential = store.load()
    if (not credential or credential.get("identity") != onboarding.identity or credential.get("verified") is not True
            or not isinstance(credential.get("pin"), str) or not re.fullmatch(r"[0-9]{6}", credential["pin"])):
        raise Blocked("ANDROID_QA_CREDENTIAL", "This disposable account and Pixel need their existing verified QA PIN record.")

    request_id = str(uuid.uuid5(uuid.NAMESPACE_URL, str(directory) + "/" + intent["txid"]))
    purpose = "sign:" + request_id
    if credential.get("pending_attempt") not in (None, purpose):
        raise Blocked("RECOVERED_PIN_UNCERTAIN", "The Pixel has an unresolved credential attempt from another run.")
    descriptor = manifest["descriptor"].encode()
    psbt_path, descriptor_path = journal.directory / "restored.psbt", journal.directory / "descriptor.txt"
    atomic_write(psbt_path, base64.b64encode(content))
    atomic_write(descriptor_path, descriptor)
    native = Native(binaries[1], {
        "profile_dir": str(profile), "psbt_file": str(psbt_path), "descriptor_file": str(descriptor_path),
        "expected_txid": intent["txid"], "cube_id": route["cube_id"], "vault_id": str(route["vault_id"]),
        "target_key_id": str(route["target_key_id"]), "target_fingerprint": route["target_fingerprint"],
        "restored_vault": {"cube_uuid": route["cube_uuid"], "master_fingerprint": manifest["root_fingerprint"],
                           "descriptor_sha256": hashlib.sha256(descriptor).hexdigest(), "psbt_sha256": proof["psbt_sha256"],
                           "target_device_id": route["target_device_id"], "owner_user_id": route["owner_user_id"],
                           "creator_device_sha256": desktop,
                           "connect_issuer_receipt_sha256": issuer_receipt},
    }, network=chain)

    def call(action, **fields):
        reply = native.call(action, request_id=request_id, **fields)
        require(reply.get("fee_sats") == fee, "CONNECT_FEE")
        return reply

    inspected = call("inspect")
    require(re.fullmatch(r"[0-9a-f]{8}", inspected.get("descriptor_id", "")), "CONNECT_DESCRIPTOR")
    approval = {**route, "account_identity": account, "desktop_identity": desktop, "request_id": request_id,
                "intent": intent, "psbt_sha256": proof["psbt_sha256"], "fee_sats": fee,
                "descriptor_id": inspected["descriptor_id"]}
    if not strict.requested:
        if credential.get("pending_attempt") is not None:
            raise Blocked("RECOVERED_PIN_UNCERTAIN", "No new signing request can start with a pending PIN attempt.")
        phone.check_account(config["account_email"])
        require(phone.check_fixture(route["cube_name"], deadline) == {
            "build": phone.build, "network": chain, "cube_visible": True}, "PIXEL_CUBE")
        strict.pin("phone_validation", {"source": "v3_cube_ui_api", "account": account, "device": phone.device_digest,
                                        "process": phone.process_identity(), "cube_name": route["cube_name"],
                                        "cube_id": route["cube_id"], "cube_uuid": route["cube_uuid"], "network": chain})
    for field in ("cube_name", "cube_uuid", "cube_id"):
        strict.pin(field, route[field])
    strict.begin_request({**approval, "phone_validation": artifacts["phone_validation"]})
    session = artifacts["strict_request"]["session_id"]
    if session is None:
        reply = call("request")
        session = reply.get("session_id")
        require(reply.get("request_id") == request_id and isinstance(session, str) and session, "SESSION")
        strict.bind_session(session)
    strict.pin("approval_binding", {**approval, "session_id": session})

    def collect():
        reply = call("collect", session_id=session, output_psbt_file=str(journal.directory / "signed.psbt"))
        require(reply.get("descriptor_id") == inspected["descriptor_id"], "CONNECT_DESCRIPTOR")
        return reply

    def unsigned_status(*statuses):
        reply = collect()
        if (reply.get("ready") is not False or type(reply.get("status")) is not int
                or reply["status"] not in statuses or type(reply.get("submitted_signature_count")) is not int
                or reply["submitted_signature_count"] != 0):
            raise Blocked("RECOVERED_APPROVAL_STATE", "The exact remote signing state changed before the protected input.")
        return True

    if not artifacts.get("approval_started"):
        strict.wait_delivery(request_id, session, collect, deadline)
        phone.approve(request_id, intent, fee, None, journal, deadline, session_id=session,
                      pin_provider=lambda: onboarding.pin_attempt(purpose), probe_pin_resume=True,
                      before_queue=lambda: unsigned_status(2, 3), before_approve=lambda: unsigned_status(3),
                      before_pin=lambda: unsigned_status(3))
    strict.require_completion(request_id, session)
    until = time.monotonic() + deadline
    while True:
        signed = collect()
        strict.require_completion(request_id, session)
        if signed.get("ready") is True:
            break
        if time.monotonic() >= until:
            raise Blocked("RECOVERED_SIGNATURE_PENDING", "The restored Vault's exact Pixel signature did not arrive.")
        time.sleep(1)
    raw = signed.get("raw_transaction")
    require(signed.get("signature_count_min") == 2 and isinstance(raw, str)
            and re.fullmatch(r"(?:[0-9a-f]{2})+", raw), "FINAL_SIGNATURES")
    strict.pin("signed_approval", {"request": artifacts["strict_request"], "pin": artifacts["strict_pin_input"],
                                  "raw_sha256": hashlib.sha256(bytes.fromhex(raw)).hexdigest()})
    onboarding.reconcile_pin(purpose)
    try:
        two_chain_broadcast.broadcast(journal, node, chain, raw, intent, fee)
    except Blocked as error:
        if isinstance(error, Failed) or broadcast_key not in artifacts:
            raise


def settings(gui_file, mobile_file, nodes_file):
    gui_config = gui_recovery.validate_config(json.loads(private_read(gui_file)))
    config = validate_config(json.loads(private_read(mobile_file)))
    require(Path(gui_config["checkout"]).resolve() == Path(__file__).resolve().parents[3], "SOURCE_CHECKOUT")
    require("android" in config and config.get("strict_acceptance") == {"version": 1}, "ANDROID_CONFIG")
    nodes = json.loads(private_read(nodes_file))
    require(type(nodes) is dict and set(nodes) == set(gui_recovery.CHAINS), "NODES")
    for node in nodes.values():
        require(type(node) is dict and set(node) == {"url", "cookie_file"}
                and isinstance(node["cookie_file"], str) and Path(node["cookie_file"]).is_absolute(), "NODE_CONFIG")
        two_chain_broadcast._core(node)  # Validate loopback and cookie-file schema before GUI work.
    return gui_config, config, nodes


def admit_pixel(settings):
    """Admit the installed isolated QA signer before Desktop creates either fixture."""
    _, config, _ = settings
    return admit_android(config["android"])


def run(settings, gui_directory, mobile_directory, deadline, *, readback_only=False, admitted_device=None):
    gui_config, config, nodes = settings
    private_read(Path(gui_directory) / "checkpoint.json")
    lease = Journal(gui_directory, {"kind": "gui_recovery", "config": gui_config, "offline_selftest": False})
    try:
        cases = [(chain, Path(mobile_directory) / chain, nodes[chain], recovered_case(lease, gui_config, chain))
                 for chain in gui_recovery.CHAINS]
        errors = {}
        if not readback_only:
            require(isinstance(admitted_device, str) and re.fullmatch(r"[0-9a-f]{64}", admitted_device)
                    and all(case[0]["target_usb_device"] == admitted_device for _, _, _, case in cases),
                    "PIXEL_ADMISSION_CHANGED")
            # A slow public observer must not hold the Pixel or stop the
            # other restored Vault from reaching its own broadcast boundary.
            for chain, directory, node, case in cases:
                try:
                    with ExitStack() as stack:
                        dispatch_case(stack, directory, config, node, case, gui_config, deadline)
                except Blocked as error:
                    errors[chain] = error

        results = []
        for chain, directory, node, case in cases:
            try:
                if not (directory / "checkpoint.json").exists():
                    raise Blocked("RECOVERED_NO_DISPATCH", f"{chain} has no saved broadcast to verify.")
                journal = case_journal(directory, config, node, case)
                try:
                    if two_chain_broadcast._receipt_key(chain, "dispatch") not in journal.data["artifacts"]:
                        raise Blocked("RECOVERED_NO_DISPATCH", f"{chain} has no saved broadcast to verify.")
                    results.append(readback(journal, node, case, deadline))
                finally:
                    journal.close()
            except Blocked as error:
                errors.setdefault(chain, error)
        if errors:
            problem = Failed if any(isinstance(error, Failed) for error in errors.values()) else Blocked
            details = ", ".join(f"{chain} {error.code}" for chain, error in errors.items())
            raise problem("RECOVERED_INCOMPLETE", "Both recovered Vaults must pass signing and readback. " + details)
        return results
    finally:
        lease.close()
