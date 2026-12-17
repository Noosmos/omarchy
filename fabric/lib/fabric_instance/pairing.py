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
import os
import platform
import re
import shutil
import socket
import subprocess
import time
from typing import Callable, Optional

from .core import (INSTANCE_ID_RE, LAYER_VERSION, ULID_RE, DeviceKey, LayerError, Paths, _secret_file, b64url, door_key, iso,
                   new_token, new_ulid, parse_iso, read_json, user_code, utcnow, verify, write_json)

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
from .beacon import omarchy_version as beacon_version
from .door import Door

# The longest grant a door may issue per mode (the contract: 900 s local; cloud up to 24 hours, capped by the claim
# deadline). A grant living longer is refused.
GRANT_MAX_TTL_S = {"local": 900, "cloud": 86400}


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


def _rotate_keys(paths: Paths, seed: dict) -> None:
    """A door uses a device key for one pairing only: after a local pairing ends without an instance, the next request
    goes out with fresh keys. A cloud VM keeps its key, because the cloud pinned it at the first request and another key
    for the same cloud is a contest that fails the cloud."""
    if seed["mode"] != "local" or read_json(paths.instance):
        return
    for f in (paths.device_key, paths.kem_key):
        if f.exists():
            f.unlink()


# Refusals that end a cloud order for good (the door refused the secret, the cloud is gone, contested or answered for
# another address, or the pairing was denied or expired): recorded, and the provisioning secret is never sent again;
# the platform makes a replacement cloud with a new seed. Anything else (an unreachable or failing door, a lost
# request, a code collision) is retried with the secret kept.
# A 403 address_mismatch is not here: it pins nothing (DESIGN-H12 6.6), and a replacement cloud's address may reach
# the door after the VM's first request; the door's window (30 minutes, then `gone`) ends the retries.
CLOUD_FINAL = {"unauthorised", "gone", "replay", "claim_contested", "pairing_denied", "pairing_expired",
               "grant_expired", "ack_gone", "ack_expired"}
CLOUD_FAILED = "pairing-failed.json"
# An ack is repeated only while the door cannot be reached; any answer of the door's own refuses it for good.
ACK_NAMES = {"http_410": "gone", "http_404": "not_found"}


def _transient(code: str) -> bool:
    """Not the door's decision: no answer, or a server error by any name (door.py calls every 5xx door_unreachable)."""
    return code == "door_unreachable" or bool(re.match(r"^http_5\d\d$", code or ""))


CONSENT = "consent"  # in the state folder: the person's unattended consent, bound to one grant (`fabric-instance consent`)


def _abandon(paths: Paths, seed: dict, code: str = "") -> None:
    for f in (paths.pending, paths.state / "grant.json", paths.state / CONSENT):
        if f.exists():
            f.unlink()
    clear_code(paths)
    _rotate_keys(paths, seed)
    if seed["mode"] == "cloud" and code in CLOUD_FINAL:
        write_json(paths.state / CLOUD_FAILED, {"code": code or "refused", "at": iso(utcnow())})
        drop_secret(paths)


def drop_secret(paths: Paths) -> None:
    """The provisioning secret is single use: once the claim is made or refused for good, the machine's copy goes."""
    seed = read_json(paths.seed_copy)
    if seed and "provisioningSecret" in (seed.get("pairing") or {}):
        seed["pairing"].pop("provisioningSecret", None)
        write_json(paths.seed_copy, seed)


def start(paths: Paths, seed: dict, door: Door, key: DeviceKey, now: Optional[_dt.datetime] = None,
          image_digest: Optional[str] = None, announce: Optional[Callable[[str], None]] = None) -> dict:
    t = now or utcnow()
    if image_digest is not None and not DIGEST_RE.match(image_digest):
        raise LayerError("image_digest", "the image manifest digest is sha256:<64 hex>")
    nonce = new_token(32)
    body = {"schema": "pairing-request/1", "requestId": new_ulid(t), "purpose": "create", "mode": seed["mode"],
            "deviceKey": {"alg": "ed25519", "publicKey": b64url(key.public)},
            "kemPublicKey": b64url(key.kem_public), "nonce": nonce, "machine": machine_facts(paths),
            # one of appVersion and imageManifestDigest is non-null. An image VM would name its manifest, but no build
            # can write the digest into the image it describes (an open point of the door's contract); until the seed
            # or the metadata service carries it, every machine names the layer as its app
            "software": {"appVersion": None if image_digest else LAYER_VERSION, "imageManifestDigest": image_digest,
                         "connectorVersion": LAYER_VERSION},
            "requestedAt": iso(t)}
    if seed["mode"] == "cloud":
        body["cloud"] = {"cloudId": seed["pairing"]["cloudId"]}
    # Every nonce this key sent is kept: the door may answer a retry with the request it already holds ("existing"),
    # whose grant echoes the first nonce.
    nonces = [n for n in ((read_json(paths.state / "sent-nonces.json") or {}).get(b64url(key.public)) or [])][-63:]
    write_json(paths.state / "sent-nonces.json", {b64url(key.public): nonces + [nonce]})
    pending = {"requestId": body["requestId"], "nonce": nonce, "mode": seed["mode"],
               "userCode": user_code(key.public, nonce), "fingerprint": key.fingerprint,
               "confirmAt": seed["pairing"]["platformUrl"], "expiresAt": None, "pollAfterSeconds": 5, "sent": False}
    # Written before the send: if the answer is lost, the next run polls this request instead of sending a second one.
    write_json(paths.pending, pending)
    secret = seed["pairing"].get("provisioningSecret") if seed["mode"] == "cloud" else None
    try:
        answer = door.request(key.sign(body), provision_secret=secret)
    except LayerError as exc:
        if exc.code != "door_unreachable":  # a definite refusal: nothing is pending at the door
            _abandon(paths, seed, exc.code)
        raise
    rid = answer.get("requestId")
    if rid not in (None, body["requestId"]):
        if not (answer.get("existing") and isinstance(rid, str) and ULID_RE.match(rid)):
            raise LayerError("door_mismatch", "the door answered for another request")
        pending["requestId"] = rid  # the door's live pairing for this key, made by an earlier attempt
        # its code was derived from that attempt's nonce, which this answer does not name: no code is shown rather
        # than a wrong one (a cloud VM is confirmed on the order, without typing a code)
        pending["userCode"] = None
    pending.update({"expiresAt": answer.get("expiresAt"), "pollAfterSeconds": answer.get("pollAfterSeconds") or 5,
                    "sent": True})
    write_json(paths.pending, pending)
    show_code(paths, pending, announce)
    return pending


# The grant fields a person reads before consenting: the door's contract patterns (pairing-grant/1), checked before
# anything is shown, so a crafted account or instance text never reaches a terminal or a console.
OWNER_RE = re.compile(r"^psp_[a-z0-9]{8,64}\Z")
SUBJECT_RE = re.compile(r"^(personal|org:[A-Za-z0-9][A-Za-z0-9_-]{0,127})\Z")
INSTANCE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}\Z")
ROLES = ("owner", "cofounder", "member")


def _shown_fields_ok(grant: dict) -> bool:
    acc, inst = grant.get("account"), grant.get("instance")
    if not isinstance(acc, dict) or not isinstance(inst, dict):
        return False
    estate = acc.get("estate")
    return bool(isinstance(acc.get("owner"), str) and OWNER_RE.match(acc["owner"])
                and isinstance(acc.get("subject"), str) and SUBJECT_RE.match(acc["subject"])
                and acc.get("role") in ROLES
                and (estate is None or (isinstance(estate, str) and 1 <= len(estate) <= 128 and estate.isprintable()))
                and isinstance(inst.get("name"), str) and INSTANCE_NAME_RE.match(inst["name"]))


def printable(value, limit: int = 128) -> str:
    """A value as it may appear on a terminal or console: printable characters only, cut to `limit`."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(value))[:limit]


def account_text(offer: dict) -> str:
    """The account a grant binds to, as the person at the machine reads it: the owner id first (what tells one
    person's account from another's), then the subject, the estate and the role."""
    estate = f", estate {printable(offer['estate'])}" if offer.get("estate") else ""
    return (f"account {printable(offer.get('owner') or offer.get('subject'))} ({printable(offer.get('subject'))}"
            f"{estate}, role {printable(offer.get('role'))})")


POLL_MAX_S = 300.0


def _poll_interval(value, default: float) -> float:
    """The door's pace, as a number of seconds from 1 to POLL_MAX_S; anything else keeps the default."""
    try:
        v = float(value)
    except (TypeError, ValueError):
        return default
    if v != v or v <= 0:  # NaN, zero, negative
        return default
    return max(1.0, min(v, POLL_MAX_S))


def show_code(paths: Paths, pending: dict, announce: Optional[Callable[[str], None]] = None) -> None:
    """The code where the person can read it: `fabric-instance status`, the runtime file
    /run/fabric-instance/pairing.txt, text consoles (getty reads /etc/issue.d; Omarchy's graphical greeter does not),
    and the terminal of `fabric-instance pair` (announce) as soon as it is known, not after the wait."""
    code = f"code {pending['userCode']}, " if pending.get("userCode") else ""
    if pending["mode"] == "cloud":
        text = (f"Fabric: confirm this machine in your account at {pending['confirmAt']} "
                f"({code}device {pending['fingerprint']})\n")
    elif pending.get("offer"):
        o = pending["offer"]
        text = (f"Fabric: code {pending['userCode']} was entered for {account_text(o)}, instance "
                f"{printable(o.get('instance'))}. If that is your account, accept here: sudo fabric-instance consent "
                f"--account {printable(o.get('owner') or o.get('subject'))}\n")
    else:
        text = (f"Fabric: to pair this machine open {pending['confirmAt']} and enter code {pending['userCode']} "
                f"(device {pending['fingerprint']}); `sudo fabric-instance status` then names the account to accept\n")
    if announce is not None:
        announce(text.rstrip("\n"))
    paths.run_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(paths.run_dir, 0o700)
    # agetty expands backslash escapes in /etc/issue.d: the console copy carries none
    for path, body in ((paths.issue, text.replace("\\", "")), (paths.run_dir / "pairing.txt", text)):
        # root only from the first byte (made 0600 under a temporary name, then renamed): getty (root) shows it on
        # the console, `sudo fabric-instance status` and `pair` (root) print it; another local user or an agent
        # cannot read the code and race the person to the website
        _write_private(path, body)
    _reload_consoles(paths)


def _write_private(path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    if tmp.exists():
        tmp.unlink()
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(body)
    os.replace(tmp, path)


def _reload_consoles(paths: Paths) -> None:
    """agetty reads /etc/issue.d only when it draws its prompt: ask it to redraw so the console shows the change."""
    if str(paths.root) == "/" and shutil.which("agetty"):
        subprocess.run(["agetty", "--reload"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def clear_code(paths: Paths) -> None:
    shown = False
    for path in (paths.issue, paths.run_dir / "pairing.txt"):
        if path.exists():
            path.unlink()
            shown = True
    if shown:
        _reload_consoles(paths)


def check_grant(paths: Paths, grant: dict, seed: dict, key: DeviceKey, pending: dict, now: _dt.datetime) -> None:
    if not verify(door_key(seed), grant):
        raise LayerError("bad_door_signature", "the grant is not signed by the pinned door key")
    if grant.get("schema") != "pairing-grant/1" or grant.get("oneTime") is not True:
        raise LayerError("grant_invalid", "not a one-time pairing-grant/1")
    if not (isinstance(grant.get("instanceId"), str) and INSTANCE_ID_RE.match(grant["instanceId"])):
        raise LayerError("grant_invalid", "the grant's instanceId breaks the contract's pattern")
    if not _shown_fields_ok(grant):
        raise LayerError("grant_invalid", "the grant's account or instance fields break the contract's patterns")
    sent = (read_json(paths.state / "sent-nonces.json") or {}).get(b64url(key.public)) or [pending["nonce"]]
    if grant.get("requestId") != pending["requestId"] or grant.get("nonce") not in sent:
        raise LayerError("grant_mismatch", "the grant answers another request")
    if grant.get("devicePublicKey") != b64url(key.public) or grant.get("deviceKeyId") != key.key_id:
        raise LayerError("grant_mismatch", "the grant is for another device key")
    if (grant.get("instance") or {}).get("mode") != seed["mode"]:
        raise LayerError("grant_mismatch", "the grant creates another mode of instance")
    try:
        issued, expires = parse_iso(grant["issuedAt"]), parse_iso(grant["expiresAt"])
    except (KeyError, ValueError):
        raise LayerError("grant_invalid", "the grant has no valid issue or expiry time")
    if (expires - issued).total_seconds() > GRANT_MAX_TTL_S[seed["mode"]] + 60:
        raise LayerError("grant_invalid", f"a {seed['mode']} grant lives at most {GRANT_MAX_TTL_S[seed['mode']]} s")
    if grant.get("sealed"):
        raise LayerError("grant_invalid", "sealed items need a layer that opens them; this one does not yet")
    if expires <= now:
        raise LayerError("grant_expired", "the grant expired before it was acknowledged")


def finish(paths: Paths, seed: dict, door: Door, key: DeviceKey, *, sleep: Callable[[float], None] = time.sleep,
           max_wait_s: float = 600.0, now: Callable[[], _dt.datetime] = utcnow,
           consent: Callable[[dict], Optional[bool]] = lambda grant: None,
           announce: Optional[Callable[[str], None]] = None) -> dict:
    """Poll until the door grants, check the grant, ask consent (local mode), record it, acknowledge it, finish.

    The grant and the ack's content are stored before the ack, so a lost ack answer is repeated on the next run (the
    door answers a repeated ack with its first result) instead of starting over on a cloud whose secret is spent."""
    pending = read_json(paths.pending)
    if not pending:
        raise LayerError("no_pairing", "start pairing first")
    if pending.get("ack"):
        return _acknowledge(paths, seed, door, key, pending, now)
    if announce is not None and pending.get("sent"):
        show_code(paths, pending, announce)  # a later `pair` run says the code (or the account) before it waits
    interval = _poll_interval(pending.get("pollAfterSeconds"), 5.0)
    waited = 0.0
    while True:
        try:
            ans = door.poll(pending["requestId"])
        except LayerError as exc:
            if exc.code in ("not_found", "http_404"):  # the door never got the request: the next run asks anew
                _abandon(paths, seed, "pairing_lost")
                raise LayerError("pairing_lost", "the door holds no such request; the next run asks again")
            if not _transient(exc.code):  # the door refused the poll itself: polling again cannot help
                _abandon(paths, seed, "poll_" + exc.code)
            raise
        state = ans["state"]
        if state in ("pending", "slow_down", "granted") and not (paths.run_dir / "pairing.txt").is_file():
            # the door holds this request, but its first answer was lost or a reboot cleared /run: show the code now
            pending["sent"] = True
            write_json(paths.pending, pending)
            show_code(paths, pending, announce)
        if state == "granted":
            break
        if state in ("denied", "expired"):
            _abandon(paths, seed, f"pairing_{state}")
            raise LayerError(f"pairing_{state}", "the door did not grant this request; the next run asks again")
        interval = max(interval, _poll_interval(ans.get("pollAfterSeconds"), interval))
        if state == "slow_down":
            interval = min(interval * 2, POLL_MAX_S)
        if waited + interval > max_wait_s:  # never sleep past the run's wait; the unit retries
            raise LayerError("pairing_timeout", "no confirmation yet; the unit retries")
        sleep(interval)
        waited += interval
    grant = ans["grant"]
    try:
        check_grant(paths, grant, seed, key, pending, now())
    except LayerError as exc:
        if exc.code == "grant_expired":  # the door answers this request with nothing else now: start over
            _abandon(paths, seed, "grant_expired")
        raise
    answer = True if seed["mode"] == "cloud" else consent(grant)
    if answer is None:
        # Nobody has answered at the machine yet: no ack, the grant stays at the door until it expires. The machine
        # names the account the code was entered for, and an unattended consent is given for this grant only.
        acc, inst = grant.get("account") or {}, grant.get("instance") or {}
        offer = {"grantId": grant["grantId"], "owner": acc.get("owner"), "subject": acc.get("subject"),
                 "estate": acc.get("estate"), "role": acc.get("role"),
                 "instance": inst.get("name") or grant.get("instanceId"), "expiresAt": grant.get("expiresAt")}
        if pending.get("offer") != offer:
            pending["offer"] = offer
            write_json(paths.pending, pending)
            show_code(paths, pending, announce)
        raise LayerError("consent_pending", "the binding waits for the person at this machine: fabric-instance consent")
    accepted = bool(answer)
    if parse_iso(grant["expiresAt"]) <= now():  # the person took longer than the grant lives
        _abandon(paths, seed, "grant_expired")
        raise LayerError("grant_expired", "the grant expired before it was accepted; the next run asks again")
    write_json(paths.state / "grant.json", grant)  # sealed items stay sealed to the KEM key
    pending["ack"] = {"grantId": grant["grantId"], "localInstanceId": new_ulid(now()), "accepted": accepted}
    write_json(paths.pending, pending)
    if (paths.state / CONSENT).exists():  # used up only now, after the expiry check: one consent, one binding
        (paths.state / CONSENT).unlink()
    return _acknowledge(paths, seed, door, key, pending, now)


def _acknowledge(paths: Paths, seed: dict, door: Door, key: DeviceKey, pending: dict,
                 now: Callable[[], _dt.datetime]) -> dict:
    a = pending["ack"]
    try:
        door.ack(pending["requestId"], key.sign({"schema": "pairing-ack/1", "requestId": pending["requestId"],
                                                 "grantId": a["grantId"], "localInstanceId": a["localInstanceId"],
                                                 "accepted": a["accepted"], "at": iso(now())}))
    except LayerError as exc:
        if not _transient(exc.code):
            # The door answered and refused this ack. A door answers a repeated ack with its first result, so a refusal
            # means it holds no ack of ours and repeating it can never succeed: start over. On a cloud VM only a final
            # code (CLOUD_FINAL) drops the provisioning secret; anything else asks again with it.
            _abandon(paths, seed, "ack_" + ACK_NAMES.get(exc.code, exc.code))
        raise
    if not a["accepted"]:
        _abandon(paths, seed, "consent_refused")
        raise LayerError("consent_refused", "the person at this machine refused the binding")
    grant = read_json(paths.state / "grant.json")
    if not grant or grant.get("grantId") != a["grantId"]:
        raise LayerError("grant_lost", "the acknowledged grant is not on this machine")
    local = {"schema": "instance-local/1", "instanceId": grant["instanceId"], "localInstanceId": a["localInstanceId"],
             "instance": grant["instance"], "account": grant["account"], "deviceKeyId": grant["deviceKeyId"],
             "fingerprint": key.fingerprint, "platformUrl": seed["pairing"]["platformUrl"],
             "endpoints": grant.get("endpoints"), "cadenceSeconds": (grant.get("beacon") or {}).get("cadenceSeconds"),
             "factoryPreset": grant.get("factoryPreset"), "pairedAt": iso(now()), "seq": 0, "state": "provisioning"}
    write_json(paths.instance, local)
    paths.pending.unlink()
    clear_code(paths)
    return local
