"""A loopback account door for the layer's tests: the instance routes of fabric/lib/fabric_instance/door.py.

It keeps the rules the machine relies on: the request is self-signed by the key it carries and fresh; (key, nonce) is
never reused; a cloud request carries its order's provisioning secret in the Provision header; both ends derive the
same code; a person confirms (the test plays the person); the grant is door-signed, one-time, echoes the request, the
key and the nonce; every later call carries valid fabric-call/1 headers; a beacon's seq must grow.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from fabric_instance import ed25519  # noqa: E402
from fabric_instance.core import (b64url, b64url_bytes, device_key_id, iso, new_ulid, parse_iso,  # noqa: E402
                                  signing_bytes, user_code, utcnow, verify, verify_call)


class FakeDoor:
    def __init__(self, signing_seed: bytes = None):
        self.seed = signing_seed or secrets.token_bytes(32)
        self.public_key = ed25519.public_key(self.seed)
        self.requests = {}    # requestId -> record
        self.seen = set()     # (publicKey, nonce)
        self.clouds = {}      # cloudId -> {"secret_sha256", "instanceId"}
        self.instances = {}   # instanceId -> {"device": pub b64, "seq": n}
        self.beacons = []
        self.calls = []       # (method, path, verified)
        self.grant_hook = None  # tests tamper with a grant through this
        self.cadence = 120
        self.desired = None
        self.used_keys = set()      # a device key is used for one pairing only (the contract's door rule)
        self.drop_reply = set()     # "request" / "ack": process the call, then hang up without an answer
        self.fail_next = {}         # "request" / "ack" -> an HTTP status answered once, before the call is processed
        self.fail_body = None       # the JSON body of that one answer
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    def close(self):
        self.server.server_close()

    @property
    def public_key_b64(self) -> str:
        return b64url(self.public_key)

    def sign(self, body: dict) -> dict:
        out = dict(body)
        out["signature"] = "ed25519:" + b64url(ed25519.sign(self.seed, signing_bytes(body)))
        return out

    def order_cloud(self, secret: str) -> str:
        """The platform's order: a cloud row with the secret's hash and the instance id it will become."""
        cloud_id = "%08x-%04x-4%03x-8%03x-%012x" % (secrets.randbits(32), secrets.randbits(16), secrets.randbits(12),
                                                      secrets.randbits(12), secrets.randbits(48))
        self.clouds[cloud_id] = {"secret_sha256": hashlib.sha256(secret.encode()).hexdigest(),
                                 "instanceId": "ins_" + "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz0123456789")
                                                                for _ in range(26))}
        return cloud_id

    # -- the person on the website
    def confirm(self, code: str, approve: bool = True) -> None:
        norm = code.upper().replace("-", "")
        for rid, r in self.requests.items():
            if r["code"].replace("-", "") == norm and r["state"] == "pending":
                self._decide(rid, approve)
                return
        raise KeyError("no pending request with that code")

    def confirm_cloud(self, cloud_id: str) -> None:
        for rid, r in self.requests.items():
            if r.get("cloudId") == cloud_id and r["state"] == "pending":
                self._decide(rid, True)
                return
        raise KeyError("no pending cloud request")

    def _decide(self, rid: str, approve: bool) -> None:
        r = self.requests[rid]
        if not approve:
            r["state"] = "denied"
            return
        t = utcnow()
        iid = self.clouds[r["cloudId"]]["instanceId"] if r.get("cloudId") else \
            "ins_" + "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(26))
        pub = b64url_bytes(r["publicKey"])
        g = {"schema": "pairing-grant/1", "grantId": new_ulid(t), "requestId": rid, "purpose": "create",
             "instanceId": iid, "instance": {"name": "fixture", "kind": "personal", "side": "fixture",
                                             "mode": r["mode"]},
             "account": {"subject": "personal", "estate": None, "owner": "psp_fixture0001", "role": "owner"},
             "deviceKeyId": device_key_id(pub), "devicePublicKey": r["publicKey"], "nonce": r["nonce"],
             "oneTime": True, "issuedAt": iso(t),
             "expiresAt": iso(t + _dt.timedelta(seconds=86400 if r["mode"] == "cloud" else 900)),
             "endpoints": {"base": self.url + "/v1/instances", "beacon": f"{self.url}/v1/instances/{iid}/beacons",
                           "registration": f"{self.url}/v1/instances/{iid}", "enrolment": f"{self.url}/v1/instances/{iid}/enrolment"},
             "beacon": {"cadenceSeconds": self.cadence}, "entitlement": None,
             "mdm": {"scope": "none", "enrolUrl": None}, "mesh": {"network": None, "mode": "none", "doorUrl": None},
             "factoryPreset": None, "memory": {"storeRef": None, "scope": {"side": "fixture", "subject": "personal",
                                                                          "estate": None}},
             "sealed": [], "issuer": {"keyName": "fixture/local/DOOR_KEY", "keyId": "fixture"}}
        if self.grant_hook:
            g = self.grant_hook(g)
        r["grant"] = g if "signature" in g else self.sign(g)
        r["state"] = "granted"

    # -- HTTP
    def _handler(self):
        door = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _err(self, code, ecode, msg="refused"):
                self._send(code, {"error": {"code": ecode, "message": msg}})

            def _raw(self):
                n = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(n) if n else b""

            def _call_ok(self, pub_b64, body):
                hdr = {k: self.headers.get(k) for k in ("Fabric-Device", "Fabric-Timestamp", "Fabric-Nonce",
                                                        "Fabric-Signature")}
                pub = b64url_bytes(pub_b64)
                ok = hdr["Fabric-Device"] == device_key_id(pub) and verify_call(pub, self.command, self.path, body, hdr)
                door.calls.append((self.command, self.path, ok))
                return ok

            def do_GET(self):
                parts = self.path.strip("/").split("/")
                if parts[:3] == ["v1", "instances", "pairings"] and len(parts) == 4:
                    r = door.requests.get(parts[3])
                    if not r:
                        return self._err(404, "not_found")
                    if not self._call_ok(r["publicKey"], b""):
                        return self._err(401, "unauthorised")
                    if r["state"] == "pending":
                        return self._send(202, {"pollAfterSeconds": 0})
                    if r["state"] == "denied":
                        return self._err(403, "denied")
                    if r["state"] == "granted":
                        return self._send(200, r["grant"])
                    return self._err(410, "gone")
                self._err(404, "not_found")

            def do_POST(self):
                parts = self.path.strip("/").split("/")
                raw = self._raw()
                msg = json.loads(raw or b"{}")
                kind = "request" if parts == ["v1", "instances", "pairings"] else \
                    "ack" if len(parts) == 5 and parts[4] == "ack" else None
                if kind in door.fail_next:
                    status = door.fail_next.pop(kind)
                    body = json.dumps(door.fail_body).encode() if door.fail_body else b""
                    door.fail_body = None
                    self.send_response(status)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return None
                if parts == ["v1", "instances", "pairings"]:
                    pub_b64 = (msg.get("deviceKey") or {}).get("publicKey", "")
                    try:
                        pub = b64url_bytes(pub_b64)
                    except ValueError:
                        return self._err(409, "conflict", "bad key")
                    if len(pub) != 32 or not verify(pub, msg):
                        return self._err(400, "bad_signature")
                    if abs((utcnow() - parse_iso(msg["requestedAt"])).total_seconds()) > 300:
                        return self._err(409, "conflict", "clock")
                    if (pub_b64, msg["nonce"]) in door.seen or msg["requestId"] in door.requests:
                        return self._err(409, "replay")
                    live = [rid for rid, x in door.requests.items()
                            if x["publicKey"] == pub_b64 and x["state"] in ("pending", "granted")]
                    if msg["mode"] == "cloud" and live:  # the VM retried: the door answers its live pairing
                        return self._send(202, {"requestId": live[0], "pollAfterSeconds": 0, "existing": True})
                    if pub_b64 in door.used_keys:
                        return self._err(409, "conflict", "a device key is used for one pairing only")
                    cloud_id = None
                    if msg["mode"] == "cloud":
                        cloud_id = (msg.get("cloud") or {}).get("cloudId")
                        auth = self.headers.get("Authorization") or ""
                        row = door.clouds.get(cloud_id)
                        if not row or not auth.startswith("Provision ") or row["secret_sha256"] != \
                                hashlib.sha256(auth[len("Provision "):].encode()).hexdigest():
                            return self._err(401, "unauthorised", "a cloud pairing needs its provisioning secret")
                        if "secret" in json.dumps(msg).lower() and auth[len("Provision "):] in raw.decode():
                            return self._err(400, "secret_in_body")
                    door.seen.add((pub_b64, msg["nonce"]))
                    door.used_keys.add(pub_b64)
                    door.requests[msg["requestId"]] = {"publicKey": pub_b64, "nonce": msg["nonce"],
                                                       "mode": msg["mode"], "cloudId": cloud_id, "state": "pending",
                                                       "code": user_code(pub, msg["nonce"]), "acked": False}
                    if "request" in door.drop_reply:
                        door.drop_reply.discard("request")
                        self.close_connection = True
                        return None
                    return self._send(202, {"requestId": msg["requestId"],
                                            "expiresAt": iso(utcnow() + _dt.timedelta(minutes=10)),
                                            "pollAfterSeconds": 0})
                if len(parts) == 5 and parts[:3] == ["v1", "instances", "pairings"] and parts[4] == "ack":
                    r = door.requests.get(parts[3])
                    if r and r["state"] == "acked" and r.get("ackResult") is not None \
                            and msg.get("grantId") == r["grant"]["grantId"] and self._call_ok(r["publicKey"], raw) \
                            and verify(b64url_bytes(r["publicKey"]), msg):
                        return self._send(200, r["ackResult"])  # a repeated ack answers the first result
                    if not r or r["state"] != "granted":
                        return self._err(410, "gone")
                    if not self._call_ok(r["publicKey"], raw):
                        return self._err(401, "unauthorised")
                    if msg.get("schema") != "pairing-ack/1" or msg.get("requestId") != parts[3] \
                            or not verify(b64url_bytes(r["publicKey"]), msg):
                        return self._err(400, "bad_signature", "pairing-ack/1 signed by the paired device")
                    if msg.get("grantId") != r["grant"]["grantId"]:
                        return self._err(409, "conflict", "grant id")
                    r["state"] = "acked"
                    r["acks"] = r.get("acks", 0) + 1
                    if msg.get("accepted"):
                        door.instances[r["grant"]["instanceId"]] = {"device": r["publicKey"], "seq": 0}
                    r["ackResult"] = {"accepted": bool(msg.get("accepted"))}
                    if "ack" in door.drop_reply:
                        door.drop_reply.discard("ack")
                        self.close_connection = True
                        return None
                    return self._send(200, r["ackResult"])
                if len(parts) == 4 and parts[:2] == ["v1", "instances"] and parts[3] == "beacons":
                    inst = door.instances.get(parts[2])
                    if not inst:
                        return self._err(404, "unknown_instance")
                    if not self._call_ok(inst["device"], raw) or not verify(b64url_bytes(inst["device"]), msg):
                        return self._err(401, "bad_signature")
                    if msg.get("seq", 0) <= inst["seq"]:
                        return self._err(409, "replay", "seq must grow")
                    inst["seq"] = msg["seq"]
                    door.beacons.append(msg)
                    ans = {"accepted": True, "serverTime": iso(utcnow()), "cadenceSeconds": door.cadence,
                           "desiredState": door.desired or "active", "commands": []}
                    return self._send(200, ans)
                self._err(404, "not_found")

        return H
