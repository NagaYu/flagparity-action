"""Licence material for running the Action locally (T-5): a fake Polar server on 127.0.0.1, a copy of the Action
whose wrapper/licence_config.py points at it, and cache entries ("cache material") seeded into a run_local cache
store. Every licence state in the tests is made from these two things only; nothing else can set it.

  scenario(name) -> {"licence_key", "action_dir", "cache_store"}   keyword arguments for run_local.run

Keys are <SENTINEL>-<scenario>. SENTINEL is FLAGPARITY_TEST_KEY_SENTINEL if set (so the file system can be
grepped for it after the run), else a fresh random value. The fake server decides its answer by the key it
receives, keeps requests in memory only and logs nothing.

The copy of the Action differs from action/ in wrapper/licence_config.py only (checked by copy_differences()).
The shipped file keeps the Polar production endpoint (J-48).
"""
import datetime as _dt
import filecmp
import json
import os
import secrets
import shutil
import socketserver
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TESTS = os.path.dirname(os.path.abspath(__file__))
ACTION = os.path.dirname(TESTS)
sys.path.insert(0, ACTION)
sys.path.insert(0, TESTS)
import run_local  # noqa: E402
from wrapper import licence as L  # noqa: E402

SENTINEL = os.environ.get("FLAGPARITY_TEST_KEY_SENTINEL") or ("fpk_sentinel_" + secrets.token_hex(20))
ORG = "1f0c5a8e-3b5d-4c2a-9f1e-7a6b2c3d4e5f"
BENEFIT = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
EMAIL = "customer-pii@example.com"
PROVIDER = "polar"
FAR_EXPIRY = "2027-11-27T00:00:00Z"
UTC = _dt.timezone.utc
TEMP_DIRS = []
_lock = threading.Lock()
_state = {"server": None, "copy": None}


def key(name):
    return "%s-%s" % (SENTINEL, name)


def now():
    return _dt.datetime.now(UTC).replace(microsecond=0)


def iso(t):
    return L.fmt(t)


def khash(k):
    return L.key_hash(PROVIDER, ORG, L.normalise_key(k))


# ------------------------------------------------------------------------------------------------ fake Polar
def granted(k, expires_at):
    """The documented ValidatedLicenseKey 200 body: echoes the key and carries customer data, as the real one."""
    return {"id": "5d1c0f9e-2a3b-4c5d-8e7f-0a1b2c3d4e5f", "created_at": "2026-11-27T00:00:00.000000Z",
            "modified_at": None, "organization_id": ORG, "customer_id": "7e6d5c4b-3a2f-4e1d-9c0b-a1b2c3d4e5f6",
            "customer": {"id": "7e6d5c4b-3a2f-4e1d-9c0b-a1b2c3d4e5f6", "email": EMAIL, "name": "Customer Name",
                         "billing_address": {"country": "JP"}, "metadata": {}},
            "member_id": None, "member": None, "benefit_id": BENEFIT, "key": k, "display_key": "****-" + k[-6:],
            "status": "granted", "limit_activations": None, "usage": 0, "limit_usage": None, "validations": 3,
            "last_validated_at": "2026-11-26T12:00:00.000000Z", "expires_at": expires_at}


NOT_FOUND = {"error": "ResourceNotFound", "detail": "Not found"}


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):  # no reverse lookup (see test_t4)
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "127.0.0.1", self.server_address[1]


def validation_error(field, value):
    """Polar's 422 body as measured (BZ-12: organization_id that is not a UUID): {"error": "RequestValidationError",
    "detail": [{"type", "loc", "msg", "input", "ctx"}]}, `input` echoing the value sent."""
    return {"error": "RequestValidationError",
            "detail": [{"type": "uuid_parsing", "loc": ["body", field],
                        "msg": "Input should be a valid UUID", "input": value,
                        "ctx": {"error": "invalid character"}}]}


class FakePolar(object):
    """Answers POST /v1/customer-portal/license-keys/validate by the received key: behaviours[key] is
    ("200", expires_at) | ("404",) | ("status", code) | ("429", retry_after | None) | ("rate", per_second)
    | ("lockout", seconds): Polar's measured 429 (BZ-12): empty body, Retry-After counting down from `seconds`
    from the first request for that key. A 422 has Polar's measured shape (BZ-12, sandbox probe): a top-level
    "error": "RequestValidationError" and "detail" items with type, loc, msg, input (the value sent) and ctx."""

    def __init__(self):
        fake = self
        self.behaviours = {}
        self.requests = []        # (key, monotonic time, status): memory only
        self.window = []          # for ("rate", n)
        self.lockouts = {}        # for ("lockout", s): key -> monotonic time of its first request

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                try:
                    body = json.loads(raw.decode("utf-8"))
                except ValueError:
                    body = {}
                status, doc, headers = fake.answer(self.path, body)
                with _lock:
                    fake.requests.append((body.get("key"), time.monotonic(), status))
                data = b"" if doc is None else json.dumps(doc).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = _Server(("127.0.0.1", 0), H)
        self.base = "http://127.0.0.1:%d" % self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def answer(self, path, body):
        if path != "/v1/customer-portal/license-keys/validate" or set(body) != {"key", "organization_id", "benefit_id"} \
                or body.get("organization_id") != ORG or body.get("benefit_id") != BENEFIT:
            bad = [f for f in ("organization_id", "benefit_id") if body.get(f) != {"organization_id": ORG,
                                                                                   "benefit_id": BENEFIT}[f]]
            field = bad[0] if bad else "key"
            return 422, validation_error(field, body.get(field)), []
        k = body["key"]
        b = self.behaviours.get(k, ("404",))
        if b[0] == "200":
            return 200, granted(k, b[1]), []
        if b[0] == "404":
            return 404, NOT_FOUND, []
        if b[0] == "status":
            if b[1] == 422:
                return 422, validation_error("organization_id", body.get("organization_id")), []
            return b[1], {"detail": "x"}, []
        if b[0] == "429":
            return 429, {"detail": "Too Many Requests"}, ([("Retry-After", str(b[1]))] if b[1] is not None else [])
        if b[0] == "lockout":
            with _lock:
                start = self.lockouts.setdefault(k, time.monotonic())
            left = max(0, int(round(b[1] - (time.monotonic() - start))))
            return 429, None, [("Retry-After", str(left))]
        if b[0] == "rate":  # b = ("rate", per_second, expires_at): 429 + Retry-After: 1 above the rate
            t = time.monotonic()
            with _lock:
                self.window = [x for x in self.window if t - x < 1.0]
                over = len(self.window) >= b[1]
                if not over:
                    self.window.append(t)
            if over:
                return 429, {"detail": "Too Many Requests"}, [("Retry-After", "1")]
            return 200, granted(k, b[2]), []
        raise AssertionError("unknown behaviour")

    def count(self, k):
        with _lock:
            return sum(1 for r in self.requests if r[0] == k)

    def statuses(self, k):
        with _lock:
            return [r[2] for r in self.requests if r[0] == k]


def server():
    if _state["server"] is None:
        _state["server"] = FakePolar()
    return _state["server"]


# ------------------------------------------------------------------------------------------------ Action copy
CONFIG_NAME = os.path.join("wrapper", "licence_config.py")
TEST_CONFIG = '''"""TEST COPY of wrapper/licence_config.py (written by tests/licence_harness.py; never shipped)."""
from . import polar

PROVIDER = polar.PROVIDER
BASE_URL = %r
ORGANIZATION_ID = %r
BENEFIT_ID = %r


def adapter():
    return polar.PolarAdapter(BASE_URL)


def provider_ref():
    return {"organization_id": ORGANIZATION_ID, "benefit_id": BENEFIT_ID}
'''


def make_copy(dst_parent, base_url=None):
    """A copy of action/ (without tests/ and caches) whose licence_config.py points at `base_url`."""
    dst = os.path.join(dst_parent, "action")
    shutil.copytree(ACTION, dst, ignore=shutil.ignore_patterns("__pycache__", "tests"))
    with open(os.path.join(dst, CONFIG_NAME), "w", encoding="utf-8") as fh:
        fh.write(TEST_CONFIG % (base_url or server().base, ORG, BENEFIT))
    return dst


def action_copy():
    if _state["copy"] is None:
        d = tempfile.mkdtemp(prefix="fp-action-copy-")
        TEMP_DIRS.append(d)
        _state["copy"] = make_copy(d)
    return _state["copy"]


def copy_differences(copy):
    """Relative paths whose bytes differ between action/ (tests and caches excluded) and `copy`."""
    diffs = []
    for d, dirs, files in os.walk(ACTION):
        dirs[:] = [x for x in dirs if x not in ("__pycache__", "tests")]
        for f in files:
            rel = os.path.relpath(os.path.join(d, f), ACTION)
            other = os.path.join(copy, rel)
            if not os.path.isfile(other) or not filecmp.cmp(os.path.join(d, f), other, shallow=False):
                diffs.append(rel)
    for d, dirs, files in os.walk(copy):
        dirs[:] = [x for x in dirs if x != "__pycache__"]
        for f in files:
            rel = os.path.relpath(os.path.join(d, f), copy)
            if not os.path.isfile(os.path.join(ACTION, rel)):
                diffs.append(rel)
    return sorted(set(diffs))


# ------------------------------------------------------------------------------------------------ cache material
def record(k, state, outcome, checked_at, last_valid_at, expires_at):
    return {"schema": L.CACHE_SCHEMA, "key_hash": khash(k), "provider": PROVIDER, "state": state, "outcome": outcome,
            "checked_at": iso(checked_at), "last_valid_at": last_valid_at and iso(last_valid_at),
            "expires_at": expires_at if (expires_at is None or isinstance(expires_at, str)) else iso(expires_at)}


def new_store():
    d = tempfile.mkdtemp(prefix="fp-cache-store-")
    TEMP_DIRS.append(d)
    return d


def seed(store, k, rec, day=None, created_ns=None, raw=None):
    """Put a record under the cache key of `day` (default: yesterday, so today's restore matches by prefix)."""
    day = day or (now() - _dt.timedelta(days=1))
    primary, _ = L.cache_keys(khash(k), day)
    data = raw if raw is not None else (json.dumps(rec, indent=1, sort_keys=True) + "\n").encode()
    run_local.seed_cache(store, primary, {L.RECORD_NAME: data}, created_ns or time.time_ns())
    return primary


# ------------------------------------------------------------------------------------------------ scenarios
def _days(n):
    return now() + _dt.timedelta(days=n)


def _hours(n):
    return now() + _dt.timedelta(hours=n)


def scenario(name):
    """The material for one licence state (§2.5). A fresh cache store every call."""
    srv, store = server(), new_store()
    k = key(name)
    if name in ("paid-verified", "row4"):
        srv.behaviours[k] = ("200", FAR_EXPIRY)
    elif name in ("paid-cached", "row2"):
        srv.behaviours[k] = ("status", 500)  # must not be asked
        seed(store, k, record(k, "PAID_VERIFIED", "VALID", _hours(-1), _hours(-1), FAR_EXPIRY))
    elif name in ("paid-expiry-grace", "row5-invalid-grace"):
        srv.behaviours[k] = ("404",)
        seed(store, k, record(k, "PAID_VERIFIED", "VALID", _days(-5), _days(-5), _days(-3)))
    elif name in ("free-expired", "row5-invalid-expired"):
        srv.behaviours[k] = ("404",)
        seed(store, k, record(k, "PAID_VERIFIED", "VALID", _days(-30), _days(-30), _days(-20)))
    elif name in ("paid-unverified", "row9-transient"):
        srv.behaviours[k] = ("status", 503)
    elif name in ("free-invalid", "row6"):
        srv.behaviours[k] = ("404",)
    elif name == "row3-invalid":
        srv.behaviours[k] = ("200", FAR_EXPIRY)  # must not be asked
        seed(store, k, record(k, "FREE_INVALID", "INVALID", _hours(-1), None, None), day=now())
    elif name == "row3-expired":
        srv.behaviours[k] = ("200", FAR_EXPIRY)  # must not be asked
        seed(store, k, record(k, "FREE_EXPIRED", "INVALID", _hours(-1), _days(-40), _days(-20)), day=now())
    elif name == "row5-valid-grace":
        srv.behaviours[k] = ("200", iso(_days(-3)))
    elif name == "row5-valid-expired":
        srv.behaviours[k] = ("200", iso(_days(-20)))
    elif name == "row7":
        srv.behaviours[k] = ("status", 503)
        seed(store, k, record(k, "PAID_VERIFIED", "VALID", _days(-30), _days(-30), _days(-20)))
    elif name == "row8":
        srv.behaviours[k] = ("status", 503)
        seed(store, k, record(k, "PAID_VERIFIED", "VALID", _days(-5), _days(-5), _days(-3)))
    elif name == "row9-misconfigured":
        srv.behaviours[k] = ("status", 422)
    elif name == "notice":
        srv.behaviours[k] = ("200", iso(_days(10) + _dt.timedelta(hours=1)))
    else:
        raise KeyError(name)
    return {"licence_key": k, "action_dir": action_copy(), "cache_store": store}


def cleanup():
    for d in TEMP_DIRS + run_local.TEMP_DIRS:
        shutil.rmtree(d, ignore_errors=True)
    del TEMP_DIRS[:]
    del run_local.TEMP_DIRS[:]
    _state["copy"] = None  # the copy was among TEMP_DIRS; the next scenario() makes a new one
