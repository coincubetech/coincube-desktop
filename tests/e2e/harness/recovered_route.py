"""Public identity of the pre-backup and restored Desktop Vault's Pixel route."""
from copy import deepcopy
import re

from .state import Failed

FIELDS = {"chain", "cube_uuid", "cube_id", "cube_name", "vault_id", "owner_user_id",
          "target_key_id", "target_fingerprint", "target_device_id", "target_usb_device"}


def validate_route(route, identity):
    if (type(route) is not dict or set(route) != FIELDS
            or route["chain"] != identity["chain"] or route["cube_uuid"] != identity["cube_id"]
            or any(type(route[name]) is not int or not 0 < route[name] <= 2**53 - 1
                   for name in ("cube_id", "vault_id", "owner_user_id", "target_key_id"))
            or type(route["cube_name"]) is not str or not re.fullmatch(r"[ -~]{1,64}", route["cube_name"])
            or route["cube_name"] != " ".join(route["cube_name"].split())
            or type(route["target_fingerprint"]) is not str or not re.fullmatch(r"[0-9a-f]{8}", route["target_fingerprint"])
            or route["target_fingerprint"] == identity["root_fingerprint"]
            or type(route["target_device_id"]) is not str or not re.fullmatch(r"[!-~]{1,128}", route["target_device_id"])
            or type(route["target_usb_device"]) is not str or not re.fullmatch(r"[0-9a-f]{64}", route["target_usb_device"])):
        raise Failed("GUI_RECOVERY_CONNECT_ROUTE", "The GUI must identify the owned chain, Vault and exact Pixel signer before backup and after restore.")
    return deepcopy(route)
