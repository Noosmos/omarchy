"""Shared pieces of the Fabric instance layer: paths, canonical JSON, signatures, the seed and the step journal.

Nothing here prints or logs a value of a secret: the device key lives in a 0600 file, the seed copy is 0600, and the
journal records step names and states only.
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import os
import re
import secrets
import tempfile
from pathlib import Path
from typing import Any, Optional

from . import ed25519, x25519

LAYER_VERSION = "0.1.0"

INSTANCE_ID_RE = re.compile(r"^ins_[a-z0-9]{26}\Z")
ULID_RE = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}\Z")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
KEY32_RE = re.compile(r"^[A-Za-z0-9_-]{43}\Z")
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+\Z")
HOSTNAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\Z")
AGENT_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}\Z")
SSH_KEY_RE = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp256|sk-ssh-ed25519@openssh\.com|ssh-rsa) [A-Za-z0-9+/=]+( .*)?\Z")
TS_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\Z")

SEED_SCHEMA = "fabric-node-seed/2"  # the account door's seed name (role instance); /1 is the estate node seed
SEED_FILE_NAMES = ("fabric-node-seed.json",)
MODES = ("local", "cloud")
CADENCE_MIN, CADENCE_MAX, CADENCE_DEFAULT = 60, 3600, 300

# Credential shapes a seed, record or beacon must never carry outside the one `claim` field.
SECRET_PATTERNS = (
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"sk_(live|test)_[A-Za-z0-9]{8,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[abpr]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"tskey-[A-Za-z0-9-]{10,}"),
)


class LayerError(Exception):
    """A refusal with a stable code; the message never carries a secret value."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


# ---------------------------------------------------------------- paths


class Paths:
    """Every file the layer touches, under one root (the real root on a machine, a temporary folder in tests)."""

    def __init__(self, root: Optional[str] = None):
        self.root = Path(root or os.environ.get("FABRIC_INSTANCE_ROOT") or "/")

    def _p(self, rel: str) -> Path:
        return self.root / rel.lstrip("/")

    @property
    def state(self) -> Path:
        return self._p("/var/lib/fabric-instance")

    @property
    def seed_copy(self) -> Path:
        return self.state / "seed.json"

    @property
    def device_key(self) -> Path:
        return self.state / "device-key.seed"

    @property
    def kem_key(self) -> Path:
        return self.state / "kem-key.private"

    @property
    def instance(self) -> Path:
        return self.state / "instance.json"

    @property
    def pending(self) -> Path:
        return self.state / "pairing-pending.json"

    @property
    def steps(self) -> Path:
        return self.state / "steps"

    @property
    def log_dir(self) -> Path:
        return self._p("/var/log/fabric-instance")

    @property
    def journal(self) -> Path:
        return self.log_dir / "firstboot.jsonl"

    @property
    def run_dir(self) -> Path:
        return self._p("/run/fabric-instance")

    @property
    def issue(self) -> Path:
        return self._p("/etc/issue.d/fabric-instance.issue")

    @property
    def etc_seed(self) -> Path:
        return self._p("/etc/fabric-instance/seed.json")

    @property
    def generic_marker(self) -> Path:
        return self.state / "image-generic"

    def seed_media_dirs(self) -> list:
        extra = os.environ.get("FABRIC_INSTANCE_SEED_DIRS")
        if extra:
            return [Path(p) for p in extra.split(os.pathsep) if p]
        return [self._p("/run/fabric-instance/private/cidata")]


# ---------------------------------------------------------------- encoding and signatures


def utcnow() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)


def iso(t: _dt.datetime) -> str:
    return t.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(text: str) -> _dt.datetime:
    if not isinstance(text, str) or not TS_RE.match(text):
        raise ValueError("not a UTC timestamp of the form YYYY-MM-DDTHH:MM:SSZ")
    return _dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_dt.timezone.utc)


def canonical(obj: Any) -> bytes:
    """RFC 8785 (JCS) form for the values these contracts use: objects with string keys, strings, integers, booleans,
    null and arrays. Floats are refused, so the number rules of RFC 8785 never come into play."""
    def check(v):
        if isinstance(v, float):
            raise ValueError("no floats in a signed contract")
        if isinstance(v, dict):
            for k, x in v.items():
                if not isinstance(k, str):
                    raise ValueError("object keys are strings")
                check(x)
        elif isinstance(v, list):
            for x in v:
                check(x)
    check(obj)
    # Keys sort by UTF-16 code units in RFC 8785; for the ASCII keys of these contracts that is Python's order.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def signing_bytes(doc: dict) -> bytes:
    """The domain line `<schema>\n` and the canonical form of the object without its signature."""
    return (str(doc.get("schema", "")) + "\n").encode("utf-8") + canonical(unsigned(doc))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_bytes(text: str) -> bytes:
    if not isinstance(text, str) or not B64URL_RE.match(text):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def fingerprint(public_key: bytes) -> str:
    """What a person compares on two screens: the first 16 hex of SHA-256 of the raw key, in 4 groups."""
    h = hashlib.sha256(public_key).hexdigest()[:16]
    return "-".join(h[i:i + 4] for i in range(0, 16, 4))


def device_key_id(public_key: bytes) -> str:
    """`dk_` and the first 16 characters of the lower-case RFC 4648 base32 of SHA-256 of the public key."""
    return "dk_" + base64.b32encode(hashlib.sha256(public_key).digest()).decode("ascii").lower()[:16]


def user_code(public_key: bytes, nonce: str) -> str:
    """The pairing code both ends derive: 40 bits of SHA-256("fabric-pair-code/1" 0x00 key nonce), Crockford."""
    digest = hashlib.sha256(b"fabric-pair-code/1\x00" + public_key + b64url_bytes(nonce)).digest()
    bits = int.from_bytes(digest[:5], "big")
    raw = "".join(CROCKFORD[(bits >> (35 - 5 * i)) & 31] for i in range(8))
    return raw[:4] + "-" + raw[4:]


def new_token(nbytes: int = 12) -> str:
    return b64url(secrets.token_bytes(nbytes))


def new_ulid(now: Optional[_dt.datetime] = None) -> str:
    ms = int((now or _dt.datetime.now(_dt.timezone.utc)).timestamp() * 1000)
    value = (ms << 80) | int.from_bytes(secrets.token_bytes(10), "big")
    return "".join(CROCKFORD[(value >> (125 - 5 * i)) & 31] for i in range(26))


def unsigned(doc: dict) -> dict:
    return {k: v for k, v in doc.items() if k not in ("signature", "signatures")}


def _secret_file(path: Path, size: int = 32) -> bytes:
    path = Path(path)
    if path.exists():
        mode = path.stat().st_mode & 0o777
        if mode & 0o077:
            raise LayerError("key_mode", f"{path} must be 0600, is {oct(mode)}")
        data = path.read_bytes()
        if len(data) != size:
            raise LayerError("key_size", f"{path} is not a {size}-byte key")
        return data
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    data = secrets.token_bytes(size)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return data


class DeviceKey:
    """The instance's Ed25519 signing key and its X25519 key-encapsulation key; each private half lives only in a
    0600 file in a 0700 folder."""

    def __init__(self, seed: bytes, kem_private: Optional[bytes] = None):
        self._seed = seed
        self.public = ed25519.public_key(seed)
        self._kem = kem_private
        self.kem_public = x25519.public_key(kem_private) if kem_private else None

    @classmethod
    def load_or_create(cls, path: Path, kem_path: Optional[Path] = None) -> "DeviceKey":
        seed = _secret_file(path)
        kem = _secret_file(kem_path) if kem_path else None
        return cls(seed, kem)

    def sign(self, body: dict) -> dict:
        out = dict(body)
        out["signature"] = "ed25519:" + b64url(ed25519.sign(self._seed, signing_bytes(body)))
        return out

    def sign_call(self, method: str, path: str, body: bytes, now: Optional[_dt.datetime] = None) -> dict:
        """The per-call headers (`fabric-call/1`) every call after the request carries."""
        ts = iso(now or utcnow())
        nonce = b64url(secrets.token_bytes(16))
        line = "\n".join(["fabric-call/1", method.upper(), path, ts, nonce, hashlib.sha256(body).hexdigest()])
        sig = b64url(ed25519.sign(self._seed, line.encode("utf-8")))
        return {"Fabric-Device": self.key_id, "Fabric-Timestamp": ts, "Fabric-Nonce": nonce,
                "Fabric-Signature": "ed25519:" + sig}

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.public)

    @property
    def key_id(self) -> str:
        return device_key_id(self.public)


def verify(public_key: bytes, doc: dict) -> bool:
    sig = doc.get("signature") if isinstance(doc, dict) else None
    if not isinstance(sig, str) or not sig.startswith("ed25519:"):
        return False
    try:
        raw = b64url_bytes(sig[len("ed25519:"):])
        msg = signing_bytes(doc)
    except ValueError:
        return False
    return ed25519.verify(public_key, msg, raw)


def verify_call(public_key: bytes, method: str, path: str, body: bytes, headers: dict) -> bool:
    try:
        sig = headers["Fabric-Signature"]
        line = "\n".join(["fabric-call/1", method.upper(), path, headers["Fabric-Timestamp"], headers["Fabric-Nonce"],
                          hashlib.sha256(body).hexdigest()])
        if not sig.startswith("ed25519:"):
            return False
        return ed25519.verify(public_key, line.encode("utf-8"), b64url_bytes(sig[len("ed25519:"):]))
    except (KeyError, ValueError, TypeError):
        return False


# ---------------------------------------------------------------- files


def write_json(path: Path, obj: Any, mode: int = 0o600) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=2, sort_keys=True, ensure_ascii=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())  # a power loss never leaves an empty or cut-off state file behind the rename
        os.replace(tmp, str(path))
        _fsync_dir(path.parent)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _fsync_dir(folder: Path) -> None:
    try:
        fd = os.open(str(folder), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def read_json(path: Path) -> Optional[Any]:
    """The document, None when the file is absent; a file that is not JSON is a named failure, never a traceback."""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except PermissionError:
        raise LayerError("no_access", f"{Path(path).name} is readable by root only: run it with sudo")
    except (ValueError, UnicodeDecodeError):
        raise LayerError("state_corrupt", f"{Path(path).name} is not readable JSON")


def append_jsonl(path: Path, obj: dict, mode: int = 0o640) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, mode)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(obj, sort_keys=True, ensure_ascii=False) + "\n")


# ---------------------------------------------------------------- the seed


def find_secrets(obj: Any, path: str = "$", allow: tuple = ()) -> list:
    """Paths inside a document whose string value has a credential shape (the `allow` paths excepted)."""
    hits = []
    if path in allow:
        return hits
    if isinstance(obj, dict):
        for k, v in obj.items():
            hits += find_secrets(v, f"{path}.{k}", allow)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            hits += find_secrets(v, f"{path}[{i}]", allow)
    elif isinstance(obj, str) and any(p.search(obj) for p in SECRET_PATTERNS):
        hits.append(path)
    return hits


def _door_url_ok(url: str) -> bool:
    if not isinstance(url, str) or not url.isprintable() or any(ch.isspace() for ch in url):
        return False  # the URL is shown to the person: no control characters or spaces
    if url.startswith("https://") and len(url) > 8:
        return True
    # Plain HTTP only to this machine's loopback: the tests' door, never a network door.
    return bool(re.match(r"^http://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(/.*)?$", url))


def validate_seed(seed: Any, now: Optional[_dt.datetime] = None) -> list:
    """Problems with a fabric-node-seed/2 document of role `instance`; empty means valid. No message echoes a value."""
    p = []
    if not isinstance(seed, dict):
        return ["the seed is not a JSON object"]
    if seed.get("schema") != SEED_SCHEMA:
        p.append(f"schema must be {SEED_SCHEMA}")
    if seed.get("role") != "instance":
        p.append("role must be instance (role node is the estate node layer, not this one)")
    known = {"schema", "role", "mode", "pairing", "hostname", "agents", "defaultAgent", "ssh", "dataVolume", "notes"}
    extra = sorted(set(seed) - known)
    if extra:
        p.append("unknown fields: " + ", ".join(extra))
    mode = seed.get("mode")
    if mode not in MODES:
        p.append("mode must be local or cloud")
    pair = seed.get("pairing")
    if not isinstance(pair, dict):
        p.append("pairing must be an object with platformUrl and doorPublicKey")
        pair = {}
    pknown = {"platformUrl", "doorPublicKey", "cloudId", "provisioningSecret", "claimDeadline"}
    pextra = sorted(set(pair) - pknown)
    if pextra:
        p.append("unknown pairing fields: " + ", ".join(pextra))
    if not _door_url_ok(pair.get("platformUrl")):
        p.append("pairing.platformUrl must be https (plain http only to loopback)")
    try:
        key = b64url_bytes(pair.get("doorPublicKey", ""))
        if len(key) != 32 or ed25519.is_small_order(key):
            p.append("pairing.doorPublicKey must be a 32-byte Ed25519 key")
    except ValueError:
        p.append("pairing.doorPublicKey must be base64url")
    cloud_fields = [k for k in ("cloudId", "provisioningSecret", "claimDeadline") if k in pair]
    if mode == "cloud":
        # The platform's clouds.id is a uuid (passioncode-platform clouds, the 0062 instance registry); the contract
        # schemas of 17.12 write it as a ULID. Both are accepted and passed through unchanged until one is settled.
        cid = pair.get("cloudId")
        if not (isinstance(cid, str) and (UUID_RE.match(cid) or ULID_RE.match(cid))):
            p.append("a cloud seed names its cloudId (uuid or ULID)")
        sec = pair.get("provisioningSecret")
        if not (isinstance(sec, str) and B64URL_RE.match(sec) and len(sec) >= 22):
            p.append("a cloud seed carries the provisioning secret (base64url, at least 16 random bytes)")
        try:
            if parse_iso(pair.get("claimDeadline")) <= (now or utcnow()):
                p.append("the claim deadline has passed")
        except ValueError:
            p.append("a cloud seed needs claimDeadline (UTC)")
    elif cloud_fields:
        p.append("only a cloud seed carries " + ", ".join(cloud_fields))
    host = seed.get("hostname")
    if host is not None and not (isinstance(host, str) and HOSTNAME_RE.match(host)):
        p.append("hostname must be a lower-case DNS label")
    agents = seed.get("agents", [])
    if not (isinstance(agents, list) and all(isinstance(a, str) and AGENT_RE.match(a) for a in agents)):
        p.append("agents must be a list of harness ids such as claude, codex, opencode")
    elif len(set(agents)) != len(agents):
        p.append("agents must not repeat")
    da = seed.get("defaultAgent")
    if da is not None and (not isinstance(agents, list) or da not in agents):
        p.append("defaultAgent must be one of agents")
    ssh = seed.get("ssh", {})
    keys = ssh.get("authorizedKeys", []) if isinstance(ssh, dict) else None
    if not (isinstance(keys, list) and all(isinstance(k, str) and SSH_KEY_RE.match(k) for k in keys)):
        p.append("ssh.authorizedKeys must be a list of public keys")
    dv = seed.get("dataVolume")
    if dv is not None:
        if not isinstance(dv, dict) or sorted(set(dv) - {"device", "sizeGb"}):
            p.append("dataVolume is an object with device and/or sizeGb")
        else:
            dev = dv.get("device")
            if dev is not None and not (isinstance(dev, str) and re.match(r"^/dev/[a-z][a-z0-9/_-]{1,62}\Z", dev)):
                p.append("dataVolume.device must be a block device path under /dev")
            size = dv.get("sizeGb", 8)
            if not (isinstance(size, int) and not isinstance(size, bool) and 1 <= size <= 4096):
                p.append("dataVolume.sizeGb must be an integer from 1 to 4096")
    hits = find_secrets(seed, allow=("$.pairing.provisioningSecret",))
    if hits:
        p.append("credential-shaped values at: " + ", ".join(hits))
    return p


def locate_seed(paths: Paths) -> Optional[Path]:
    """The seed's source: the file cloud-init or an installer wrote, else a mounted cidata drive."""
    if paths.etc_seed.is_file():
        return paths.etc_seed
    for d in paths.seed_media_dirs():
        for name in SEED_FILE_NAMES:
            cand = Path(d) / name
            if cand.is_file():
                return cand
    return None


def load_seed(path: Path, now: Optional[_dt.datetime] = None) -> dict:
    try:
        seed = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise LayerError("seed_unreadable", f"{path} is not readable JSON")
    problems = validate_seed(seed, now)
    if problems:
        raise LayerError("seed_invalid", "; ".join(problems))
    return seed


def door_key(seed: dict) -> bytes:
    return b64url_bytes(seed["pairing"]["doorPublicKey"])
