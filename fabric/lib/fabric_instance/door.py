"""The account door's instance API as this machine calls it (everything is outbound from the machine).

    POST {platform}/v1/instances/pairings                    pairing-request/1 (self-signed); cloud adds
                                                             `Authorization: Provision <secret>`   -> 202 pending
    GET  {platform}/v1/instances/pairings/{requestId}        call-signed   -> 202 pending | 200 pairing-grant/1
                                                                             | 403 denied | 410 expired or consumed
    POST {platform}/v1/instances/pairings/{requestId}/ack    call-signed   pairing-ack/1 (signed body)
    POST {platform}/v1/instances/{instanceId}/beacons        call-signed, instance-beacon/1 (signed)
                                                             -> {accepted, serverTime, desiredState, cadenceSeconds}

A call after the request carries the `fabric-call/1` headers (device key id, time, nonce, signature over method, path,
time, nonce and the body's SHA-256). A refusal comes back as 4xx with {"error": {"code", "message"}}.
"""
from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional, Tuple

from .core import DeviceKey, LayerError, _door_url_ok

USER_AGENT = "fabric-instance/0.2 (+omarchy)"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is refused: a seed or the provisioning secret never follows one to another host or scheme."""

    def redirect_request(self, *a, **kw):
        return None


NO_REDIRECT = urllib.request.build_opener(_NoRedirect)


class Door:
    def __init__(self, url: str, key: Optional[DeviceKey] = None, timeout: float = 20.0):
        if not _door_url_ok(url):
            raise LayerError("door_url", "the door is https, or plain http on loopback only")
        self.url = url.rstrip("/")
        self.base_path = urllib.parse.urlsplit(self.url).path
        self.key = key
        self.timeout = timeout

    def _call(self, method: str, path: str, body: Optional[dict] = None, *, signed_call: bool = True,
              extra: Optional[dict] = None) -> Tuple[int, dict]:
        data = b"" if body is None else json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT, "Accept": "application/json"}
        if signed_call:
            if self.key is None:
                raise LayerError("no_key", "a signed call needs the device key")
            headers.update(self.key.sign_call(method, self.base_path + path, data))
        if extra:
            headers.update(extra)
        req = urllib.request.Request(self.url + path, data=data if body is not None else None, method=method,
                                     headers=headers)
        try:
            with NO_REDIRECT.open(req, timeout=self.timeout) as resp:
                status, payload = resp.status, json.loads(resp.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            try:
                payload = json.loads(exc.read().decode("utf-8") or "{}")
            except (ValueError, OSError, http.client.HTTPException):
                payload = {}
            finally:
                exc.close()
            status = exc.code
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as exc:
            # no answer, a cut-off answer or one that is not JSON: the door may yet have acted, so nothing is final
            raise LayerError("door_unreachable", type(exc).__name__)
        if not isinstance(payload, dict):
            raise LayerError("door_unreachable", "the answer is not a JSON object")
        return status, payload

    @staticmethod
    def _refused(status: int, payload: dict) -> LayerError:
        """A refusal with the door's own code. A server error, a timeout, a rate limit or a redirect (never followed)
        is not the door's decision: it is `door_unreachable`, which every caller retries without giving anything up."""
        if status >= 500 or status in (408, 429) or 300 <= status < 400:
            return LayerError("door_unreachable", f"http {status}")
        err = payload.get("error") if isinstance(payload.get("error"), dict) else {}
        code, message = str(err.get("code") or f"http_{status}"), str(err.get("message") or "refused")
        if message.startswith("claim_contested"):  # the door names a contested cloud in its 409 message
            code = "claim_contested"
        return LayerError(code, message)

    def request(self, msg: dict, provision_secret: Optional[str] = None) -> dict:
        extra = {"Authorization": "Provision " + provision_secret} if provision_secret else None
        status, payload = self._call("POST", "/v1/instances/pairings", msg, signed_call=False, extra=extra)
        if status not in (200, 201, 202):
            raise self._refused(status, payload)
        return payload

    def poll(self, request_id: str) -> dict:
        status, payload = self._call("GET", "/v1/instances/pairings/" + urllib.parse.quote(request_id, safe=""))
        if status == 200:
            return {"state": "granted", "grant": payload}
        if status == 202:
            return {"state": "pending", "pollAfterSeconds": payload.get("pollAfterSeconds")}
        if status == 429:
            return {"state": "slow_down", "pollAfterSeconds": payload.get("pollAfterSeconds")}
        # A 403 or 410 is the door's answer only with the door's own JSON; a proxy's or firewall's page is not
        code = str((payload.get("error") or {}).get("code") if isinstance(payload.get("error"), dict)
                   else payload.get("state") or "")
        if status == 403 and code == "denied":  # another 403 of the door's (forbidden, address_mismatch) is no denial
            return {"state": "denied"}
        if status == 410 and code in ("gone", "expired", "consumed", "burnt", "contested"):
            return {"state": "expired"}
        if status in (403, 404, 410) and not isinstance(payload.get("error"), dict):
            raise LayerError("door_unreachable", f"http {status} without the door's answer")
        raise self._refused(status, payload)

    def ack(self, request_id: str, msg: dict) -> dict:
        """pairing-ack/1, signed by the device key in its body and on the call (the door checks both)."""
        status, payload = self._call("POST", f"/v1/instances/pairings/{urllib.parse.quote(request_id, safe='')}/ack",
                                     msg)
        if status in (403, 410) and not isinstance(payload.get("error"), dict):
            # as for the poll: a proxy's or firewall's page is not the door refusing the ack
            raise LayerError("door_unreachable", f"http {status} without the door's answer")
        if status != 200:
            raise self._refused(status, payload)
        return payload

    def beacon(self, instance_id: str, msg: dict) -> dict:
        status, payload = self._call("POST", f"/v1/instances/{urllib.parse.quote(instance_id, safe='')}/beacons", msg)
        if status != 200:
            raise self._refused(status, payload)
        return payload
