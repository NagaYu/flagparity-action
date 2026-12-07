"""Polar adapter for wrapper.licence_verify (reference implementation; BUSINESS-PHASE1-DESIGN.md §2.2; T-4).

Endpoint (Polar API reference, customer-portal/license-keys/validate, API version 2026-10, read 2026-11-27):
  POST https://api.polar.sh/v1/customer-portal/license-keys/validate   (sandbox: https://sandbox-api.polar.sh)
  "This endpoint doesn't require authentication"; body application/json, required `key` and `organization_id`
  (uuid4), optional `benefit_id` (uuid4). We send exactly {key, organization_id, benefit_id} (§2.2, §2.7): no
  activation_id, conditions, customer_id or increment_usage (R-4).

Mapping (§2.1-§2.2):
  200 + documented shape (status "granted", benefit_id = ours, expires_at null | date-time)  -> VALID
  200 whose body is not JSON (or is too large)                                               -> TRANSIENT
  200 that is JSON but not the documented shape (other status, other benefit, bad expires_at) -> MISCONFIGURED
  404 with the documented body {"error": "ResourceNotFound", ...}                            -> INVALID
      (Polar: "not found, revoked, disabled, or expired, or ..."; 404 alone cannot tell these apart, §2.5 / T-5)
  404 without the documented body (e.g. an HTML page from something in between)              -> MISCONFIGURED
  422, 400, 3xx (redirects are never followed), other 4xx, other 2xx                         -> MISCONFIGURED
  429 (Retry-After read), 408, 5xx, timeout, DNS, TLS, connection errors, broken HTTP         -> TRANSIENT
  bad provider_ref / key / timeout / base URL                                                -> MISCONFIGURED, no request

No clock is used: whether a VALID key's expires_at is already in the past is decided by T-5's state machine.
Nothing is logged or printed. From the response only status, benefit_id and expires_at are read; the body, the
customer object and the echoed key are dropped. Standard library only; Python 3.9+.
"""
import datetime as _dt
import email.utils
import http.client
import json
import re
import socket
import ssl
import threading
from urllib.parse import urlsplit

from . import licence_verify as LV

PROVIDER = "polar"
PRODUCTION = "https://api.polar.sh"
SANDBOX = "https://sandbox-api.polar.sh"
PATH = "/v1/customer-portal/license-keys/validate"
USER_AGENT = "flagparity-action"
MAX_BODY_BYTES = 1 << 20
_LOOPBACK = ("127.0.0.1", "localhost", "::1")

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_DT = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$")


def _endpoint(base_url):
    """(scheme, host, port) for an allowed base URL, else None. Allowed: Polar production and sandbox over https,
    and loopback (127.0.0.1 / localhost / ::1, http or https) for the local fake server."""
    if base_url in (PRODUCTION, SANDBOX):
        return "https", urlsplit(base_url).hostname, 443
    try:
        u = urlsplit(base_url)
        port = u.port
    except (TypeError, ValueError, AttributeError):
        return None
    if (u.scheme not in ("http", "https") or u.hostname not in _LOOPBACK or u.username is not None
            or u.password is not None or u.path not in ("", "/") or u.query or u.fragment):
        return None
    return u.scheme, u.hostname, port or (443 if u.scheme == "https" else 80)


def parse_datetime(value):
    """ISO-8601 date-time with an explicit offset -> 'YYYY-MM-DDTHH:MM:SSZ' (UTC, fraction dropped), else None."""
    if not isinstance(value, str):
        return None
    m = _DT.match(value)
    if not m:
        return None
    y, mo, d, h, mi, s, _frac, tz = m.groups()
    try:
        if tz in ("Z", "z"):
            off = _dt.timezone.utc
        else:
            sign = 1 if tz[0] == "+" else -1
            hh, mm = int(tz[1:3]), int(tz[4:6])
            if hh > 23 or mm > 59:
                return None
            off = _dt.timezone(sign * _dt.timedelta(hours=hh, minutes=mm))
        t = _dt.datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), tzinfo=off)
        return t.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError):
        return None


def _http_date(value):
    try:
        t = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if t is None:
        return None
    return t if t.tzinfo is not None else t.replace(tzinfo=_dt.timezone.utc)


def retry_after(headers):
    """Retry-After in seconds (delta-seconds, or an HTTP-date relative to the response's Date header), else None."""
    v = headers.get("retry-after")
    if v is None:
        return None
    v = v.strip()
    if re.match(r"^\d{1,10}$", v):
        return float(int(v))
    when, now = _http_date(v), _http_date(headers.get("date") or "")
    if when is None or now is None:
        return None
    return max(0.0, (when - now).total_seconds())


def _json(body):
    try:
        return True, json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False, None


class PolarAdapter(object):
    provider = PROVIDER

    def __init__(self, base_url=PRODUCTION):
        self.base_url = base_url

    def __repr__(self):
        return "PolarAdapter(base_url=%r)" % (self.base_url,)

    # -- one request ---------------------------------------------------------------------------------------------
    def validate(self, req):
        R = LV.Result
        ep = _endpoint(self.base_url)
        if ep is None:
            return R(LV.MISCONFIGURED, PROVIDER, "config_base_url")
        key = getattr(req, "key", None)
        ref = getattr(req, "provider_ref", None) or {}
        if not isinstance(key, str) or not key:
            return R(LV.MISCONFIGURED, PROVIDER, "config_key")
        org, benefit = ref.get("organization_id"), ref.get("benefit_id")
        if not isinstance(org, str) or not _UUID.match(org):
            return R(LV.MISCONFIGURED, PROVIDER, "config_organization_id")
        if not isinstance(benefit, str) or not _UUID.match(benefit):
            return R(LV.MISCONFIGURED, PROVIDER, "config_benefit_id")
        timeout = LV.effective_timeout(getattr(req, "timeout_s", None))
        if timeout is None:
            return R(LV.MISCONFIGURED, PROVIDER, "config_timeout")

        body = json.dumps({"key": key, "organization_id": org, "benefit_id": benefit},
                          separators=(",", ":")).encode("utf-8")
        got = self._exchange(ep, body, timeout)
        del body
        if isinstance(got, str):
            return R(LV.MISCONFIGURED if got == "internal" else LV.TRANSIENT, PROVIDER, got)
        return self._classify(got, benefit)

    def _exchange(self, ep, body, timeout):
        """Returns (status, headers, body | None if too large) or a failure code. The whole exchange (DNS, connect,
        TLS, send, response) is bounded by `timeout`: the request runs in a daemon thread that is abandoned when
        the bound passes; each socket operation is also bounded by it."""
        box = {}

        def run():
            try:
                box["ok"] = _http(ep, body, timeout)
            except BaseException as e:  # noqa: BLE001 - classified below, never re-raised or printed
                box["code"] = _failure_code(e)

        t = threading.Thread(target=run, name="flagparity-licence-polar", daemon=True)
        t.start()
        t.join(timeout)
        if t.is_alive():
            return "timeout"
        if "ok" in box:
            return box["ok"]
        return box.get("code", "internal")

    @staticmethod
    def _classify(got, benefit):
        R = LV.Result
        status, headers, body = got
        if status == 200:
            if body is None:
                return R(LV.TRANSIENT, PROVIDER, "body_too_large")
            ok, doc = _json(body)
            if not ok:
                return R(LV.TRANSIENT, PROVIDER, "bad_json")
            if not isinstance(doc, dict) or "status" not in doc or "expires_at" not in doc \
                    or not isinstance(doc.get("benefit_id"), str):
                return R(LV.MISCONFIGURED, PROVIDER, "bad_schema")
            if doc["status"] != "granted":
                return R(LV.MISCONFIGURED, PROVIDER, "unexpected_status")
            if doc["benefit_id"].lower() != benefit.lower():
                return R(LV.MISCONFIGURED, PROVIDER, "benefit_mismatch")
            exp = doc["expires_at"]
            if exp is not None:
                exp = parse_datetime(exp)
                if exp is None:
                    return R(LV.MISCONFIGURED, PROVIDER, "bad_expires_at")
            return R(LV.VALID, PROVIDER, "http_200", expires_at=exp)
        if status == 404:
            ok, doc = _json(body) if body is not None else (False, None)
            if ok and isinstance(doc, dict) and doc.get("error") == "ResourceNotFound":
                return R(LV.INVALID, PROVIDER, "http_404")
            return R(LV.MISCONFIGURED, PROVIDER, "http_404_unrecognised")
        if status == 429:
            return R(LV.TRANSIENT, PROVIDER, "http_429", retry_after_s=retry_after(headers))
        if 500 <= status <= 599:
            return R(LV.TRANSIENT, PROVIDER, "http_5xx")
        if status == 408:
            return R(LV.TRANSIENT, PROVIDER, "http_408")
        if status in (400, 422):
            return R(LV.MISCONFIGURED, PROVIDER, "http_%d" % status)
        if 400 <= status <= 499:
            return R(LV.MISCONFIGURED, PROVIDER, "http_4xx_other")
        if 300 <= status <= 399:
            return R(LV.MISCONFIGURED, PROVIDER, "http_3xx")
        if 200 <= status <= 299:
            return R(LV.MISCONFIGURED, PROVIDER, "http_2xx_other")
        return R(LV.MISCONFIGURED, PROVIDER, "http_other")


def _http(ep, body, timeout):
    scheme, host, port = ep
    if scheme == "https":
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("POST", PATH, body=body, headers={"Content-Type": "application/json",
                                                       "Accept": "application/json", "User-Agent": USER_AGENT})
        resp = conn.getresponse()
        headers = {}
        for k, v in resp.getheaders():
            if k.lower() in ("retry-after", "date"):
                headers[k.lower()] = v
        data = resp.read(MAX_BODY_BYTES + 1)
        return resp.status, headers, (data if len(data) <= MAX_BODY_BYTES else None)
    finally:
        conn.close()


def _failure_code(e):
    if isinstance(e, (socket.timeout, TimeoutError)):
        return "timeout"
    if isinstance(e, ssl.SSLError):
        return "tls"
    if isinstance(e, socket.gaierror):
        return "dns"
    if isinstance(e, ConnectionError):
        return "connection"
    if isinstance(e, http.client.HTTPException):
        return "bad_http"
    if isinstance(e, OSError):
        return "network"
    return "internal"
