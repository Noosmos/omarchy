"""Pairing this machine to an account through the account door (the handshake of the instance contract).

1. The machine sends pairing-request/1, self-signed with a new device key, with its X25519 key for sealed items.
2. Both ends derive the user code from the key and the nonce, so a relay that swaps the key changes the code. A local
   machine shows the code and fingerprint; the person types the code on the website. A cloud VM authenticates with
   the one-time provisioning secret of its order (an HTTP header, never the body), and the person who ordered it
   confirms on the website without typing.
3. The door answers the machine's poll with pairing-grant/1 signed by the door key the seed pinned. The machine checks
   the signature and every echo (request, key, nonce), the one-time flag and the expiry, then acknowledges once.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import platform
import socket
import time
from typing import Callable, Optional

from .core import (LAYER_VERSION, DeviceKey, LayerError, Paths, _secret_file, b64url, door_key, iso, new_token,
                   new_ulid, parse_iso, read_json, user_code, utcnow, verify, write_json)
from .beacon import omarchy_version as beacon_version
from .door import Door

GRANT_MAX_TTL_S = 300


ARCHES = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "x86_64", "amd64": "x86_64"}
MACHINE_ID_CONTEXT = b"fabric-instance machineId v1"


def machine_facts(paths: Paths) -> dict:
    """The machine block of pairing-request/1 (exactly machineId, platform, arch, model, hostname, osVersion): what the
    website shows next to the code, nothing a person would call private. machineId is never the raw /etc/machine-id:
    it is HMAC-SHA256 keyed by it over a fixed context (the app-specific id systemd recommends), so it is stable on
    this machine, differs on every clone (first boot makes a new machine-id) and cannot be joined with other apps' ids.
    """
    arch = ARCHES.get((platform.machine() or "").lower())
    if arch is None:
        raise LayerError("unsupported_arch", f"an instance runs on arm64 or x86_64, not {platform.machine()!r}")
    mid_file = paths.root / "etc/machine-id"
    mid = mid_file.read_bytes().strip() if mid_file.is_file() else b""
    if not mid:  # no machine-id (a container): a random per-install value kept beside the device key
        mid = b64url(_secret_file(paths.state / "machine-salt", 32)).encode()
    model = ""
    dmi = paths.root / "sys/class/dmi/id/product_name"
    if dmi.is_file():
        model = " ".join(dmi.read_text(encoding="utf-8", errors="replace").split())
    version = beacon_version(paths)
    return {"machineId": "sha256:" + hmac.new(mid, MACHINE_ID_CONTEXT, hashlib.sha256).hexdigest(),
            "platform": "linux", "arch": arch, "model": (model or "unknown")[:64],
            "hostname": (socket.gethostname() or "localhost")[:63],
            "osVersion": ("omarchy-" + version if version else "omarchy")[:32]}


def start(paths: Paths, seed: dict, door: Door, key: DeviceKey, now: Optional[_dt.datetime] = None,
          image_digest: Optional[str] = None) -> dict:
    t = now or utcnow()
    nonce = new_token(32)
    body = {"schema": "pairing-request/1", "requestId": new_ulid(t), "purpose": "create", "mode": seed["mode"],
            "deviceKey": {"alg": "ed25519", "publicKey": b64url(key.public)},
            "kemPublicKey": b64url(key.kem_public), "nonce": nonce, "machine": machine_facts(paths),
            # one of appVersion and imageManifestDigest is non-null: an image VM names its manifest, a machine that
            # installed the layer by hand names the layer as its app
            "software": {"appVersion": None if image_digest else LAYER_VERSION, "imageManifestDigest": image_digest,
                         "connectorVersion": LAYER_VERSION},
            "requestedAt": iso(t)}
    if seed["mode"] == "cloud":
        body["cloud"] = {"cloudId": seed["pairing"]["cloudId"]}
    secret = seed["pairing"].get("provisioningSecret") if seed["mode"] == "cloud" else None
    answer = door.request(key.sign(body), provision_secret=secret)
    if answer.get("requestId") not in (None, body["requestId"]):
        raise LayerError("door_mismatch", "the door answered for another request")
    pending = {"requestId": body["requestId"], "nonce": nonce, "mode": seed["mode"],
               "userCode": user_code(key.public, nonce), "fingerprint": key.fingerprint,
               "confirmAt": seed["pairing"]["platformUrl"], "expiresAt": answer.get("expiresAt"),
               "pollAfterSeconds": answer.get("pollAfterSeconds") or 5}
    write_json(paths.pending, pending)
    show_code(paths, pending)
    return pending


def show_code(paths: Paths, pending: dict) -> None:
    """The code on the console before login (getty reads /etc/issue.d) and in a runtime file for the desktop."""
    if pending["mode"] == "cloud":
        text = (f"Fabric: confirm this machine in your account at {pending['confirmAt']} "
                f"(code {pending['userCode']}, device {pending['fingerprint']})\n")
    else:
        text = (f"Fabric: to pair this machine open {pending['confirmAt']} and enter code {pending['userCode']} "
                f"(device {pending['fingerprint']})\n")
    for path in (paths.issue, paths.run_dir / "pairing.txt"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def clear_code(paths: Paths) -> None:
    for path in (paths.issue, paths.run_dir / "pairing.txt"):
        if path.exists():
            path.unlink()


def check_grant(grant: dict, seed: dict, key: DeviceKey, pending: dict, now: _dt.datetime) -> None:
    if not verify(door_key(seed), grant):
        raise LayerError("bad_door_signature", "the grant is not signed by the pinned door key")
    if grant.get("schema") != "pairing-grant/1" or grant.get("oneTime") is not True:
        raise LayerError("grant_invalid", "not a one-time pairing-grant/1")
    if grant.get("requestId") != pending["requestId"] or grant.get("nonce") != pending["nonce"]:
        raise LayerError("grant_mismatch", "the grant answers another request")
    if grant.get("devicePublicKey") != b64url(key.public) or grant.get("deviceKeyId") != key.key_id:
        raise LayerError("grant_mismatch", "the grant is for another device key")
    if (grant.get("instance") or {}).get("mode") != seed["mode"]:
        raise LayerError("grant_mismatch", "the grant creates another mode of instance")
    try:
        issued, expires = parse_iso(grant["issuedAt"]), parse_iso(grant["expiresAt"])
    except (KeyError, ValueError):
        raise LayerError("grant_invalid", "the grant has no valid issue or expiry time")
    if (expires - issued).total_seconds() > GRANT_MAX_TTL_S:
        raise LayerError("grant_invalid", "a grant lives at most 300 seconds")
    if expires <= now:
        raise LayerError("grant_expired", "the grant expired before it was acknowledged")


def finish(paths: Paths, seed: dict, door: Door, key: DeviceKey, *, sleep: Callable[[float], None] = time.sleep,
           max_wait_s: float = 600.0, now: Callable[[], _dt.datetime] = utcnow,
           consent: Callable[[dict], bool] = lambda grant: True) -> dict:
    """Poll until the door grants, check the grant, ask consent (local mode), acknowledge it once, record it."""
    pending = read_json(paths.pending)
    if not pending:
        raise LayerError("no_pairing", "start pairing first")
    interval = float(pending.get("pollAfterSeconds") or 5)
    waited = 0.0
    while True:
        ans = door.poll(pending["requestId"])
        state = ans["state"]
        if state == "granted":
            break
        if state in ("denied", "expired"):
            paths.pending.unlink()
            clear_code(paths)
            raise LayerError(f"pairing_{state}", "the door did not grant this request; the next run asks again")
        interval = max(interval, float(ans.get("pollAfterSeconds") or interval))
        if state == "slow_down":
            interval *= 2
        if waited >= max_wait_s:
            raise LayerError("pairing_timeout", "no confirmation yet; the unit retries")
        sleep(interval)
        waited += interval
    grant = ans["grant"]
    check_grant(grant, seed, key, pending, now())
    accepted = seed["mode"] == "cloud" or bool(consent(grant))
    local_id = new_ulid(now())
    door.ack(pending["requestId"], key.sign({"schema": "pairing-ack/1", "requestId": pending["requestId"],
                                             "grantId": grant["grantId"], "localInstanceId": local_id,
                                             "accepted": accepted, "at": iso(now())}))
    if not accepted:
        paths.pending.unlink()
        clear_code(paths)
        raise LayerError("consent_refused", "the person at this machine refused the binding")
    write_json(paths.state / "grant.json", grant)  # sealed items stay sealed to the KEM key
    local = {"schema": "instance-local/1", "instanceId": grant["instanceId"], "localInstanceId": local_id,
             "instance": grant["instance"], "account": grant["account"], "deviceKeyId": grant["deviceKeyId"],
             "fingerprint": key.fingerprint, "platformUrl": seed["pairing"]["platformUrl"],
             "endpoints": grant.get("endpoints"), "cadenceSeconds": (grant.get("beacon") or {}).get("cadenceSeconds"),
             "factoryPreset": grant.get("factoryPreset"), "pairedAt": iso(now()), "seq": 0, "state": "provisioning"}
    write_json(paths.instance, local)
    paths.pending.unlink()
    clear_code(paths)
    return local
