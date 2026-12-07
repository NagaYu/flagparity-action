"""T-4 tests (business Phase 2, part 3): the MoR-independent verification interface (wrapper.licence_verify) and the
Polar adapter (wrapper.polar), against a local fake Polar server (BUSINESS-PHASE1-DESIGN.md §2.1, §2.2, §2.7).

  python3 -m unittest discover -s action/tests -v

Nothing here reaches a real host: every name resolution in this process goes through a guard that only lets
127.0.0.1 / localhost / ::1 through (others fail as DNS errors and are recorded). The fake server keeps what it
received in memory only and logs nothing.

Optional environment:
  FLAGPARITY_TEST_KEY_SENTINEL  the licence key the tests use (default: a fresh random value per run). Set it to
                                grep the file system for it after the run (BUSINESS-PHASE2-3.md §2.2).
  FLAGPARITY_TEST_T4_TABLE      write the measured response -> outcome table (JSON, no key) to this path.
"""
import contextlib
import email.utils
import io
import json
import logging
import os
import pickle
import secrets
import shutil
import socket
import socketserver
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TESTS = os.path.dirname(os.path.abspath(__file__))
ACTION = os.path.dirname(TESTS)
sys.path.insert(0, ACTION)
from wrapper import licence_verify as LV  # noqa: E402
from wrapper import polar  # noqa: E402

KEY = os.environ.get("FLAGPARITY_TEST_KEY_SENTINEL") or ("fpk_t4_" + secrets.token_hex(16))
ORG = "1f0c5a8e-3b5d-4c2a-9f1e-7a6b2c3d4e5f"
BENEFIT = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
OTHER_BENEFIT = "0b1c2d3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e"
EMAIL = "customer-pii@example.com"  # in the fake 200 body; must not come back out either
REF = {"organization_id": ORG, "benefit_id": BENEFIT}
LOOPBACK = ("127.0.0.1", "localhost", "::1")

_state = {"blocked": [], "tmp": None, "start": None, "table": [], "orig_getaddrinfo": None}


def _guard_getaddrinfo(host, *a, **kw):
    h = host.decode() if isinstance(host, bytes) else host
    if h not in LOOPBACK:
        _state["blocked"].append((h, a[0] if a else kw.get("port")))
        raise socket.gaierror(socket.EAI_NONAME, "blocked by the T-4 test guard (no real network)")
    return _state["orig_getaddrinfo"](host, *a, **kw)


def setUpModule():
    _state["start"] = time.time()
    _state["tmp"] = tempfile.mkdtemp(prefix="fp-t4-")
    _state["orig_getaddrinfo"] = socket.getaddrinfo
    socket.getaddrinfo = _guard_getaddrinfo


def tearDownModule():
    socket.getaddrinfo = _state["orig_getaddrinfo"]
    shutil.rmtree(_state["tmp"], ignore_errors=True)


# ---- fake Polar ------------------------------------------------------------------------------------------------

def granted(**over):
    """A 200 body with the documented ValidatedLicenseKey fields (all required fields present). It echoes the key
    and carries customer data, as the real one does."""
    doc = {"id": "5d1c0f9e-2a3b-4c5d-8e7f-0a1b2c3d4e5f", "created_at": "2026-11-27T00:00:00.000000Z",
           "modified_at": None, "organization_id": ORG, "customer_id": "7e6d5c4b-3a2f-4e1d-9c0b-a1b2c3d4e5f6",
           "customer": {"id": "7e6d5c4b-3a2f-4e1d-9c0b-a1b2c3d4e5f6", "email": EMAIL, "name": "Customer Name",
                        "billing_address": {"country": "JP"}, "metadata": {}},
           "member_id": None, "member": None, "benefit_id": BENEFIT, "key": KEY,
           "display_key": "****-" + KEY[-6:], "status": "granted", "limit_activations": None, "usage": 0,
           "limit_usage": None, "validations": 3, "last_validated_at": "2026-11-26T12:00:00.000000Z",
           "expires_at": "2027-11-27T09:30:00.123456Z"}
    doc.update(over)
    return doc


def without(name):
    d = granted()
    del d[name]
    return d


class _Server(ThreadingHTTPServer):
    def server_bind(self):
        # HTTPServer.server_bind also calls socket.getfqdn(host), a reverse lookup that took 35 s on one macOS
        # Python 3.14 build; the fake server does not need a server name.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "127.0.0.1", self.server_address[1]


class FakePolar(object):
    """ThreadingHTTPServer on 127.0.0.1:<free port>. `scenario(handler)` writes the response."""

    def __init__(self):
        fake = self
        self.requests = []
        self.release = threading.Event()
        self.scenario = None

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):  # the default writes request lines to stderr; keep it silent
                pass

            def _any(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                fake.requests.append({"method": self.command, "path": self.path,
                                      "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
                fake.scenario(self)

            do_POST = do_GET = do_PUT = _any

        self.server = _Server(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.base = "http://127.0.0.1:%d" % self.port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.release.set()
        self.server.shutdown()
        self.server.server_close()


def send(h, status, body=b"", headers=(), auto=True):
    if isinstance(body, (dict, list, str, int)) and not isinstance(body, bytes):
        body = json.dumps(body).encode()
    if auto:
        h.send_response(status)
    else:
        h.send_response_only(status)
    hs = dict(headers)
    hs.setdefault("Content-Type", "application/json")
    hs.setdefault("Content-Length", str(len(body)))
    for k, v in hs.items():
        h.send_header(k, v)
    h.end_headers()
    h.wfile.write(body)


def json_resp(status, doc, headers=()):
    return lambda h: send(h, status, doc, headers)


def raw_resp(status, data, ctype="application/json", headers=()):
    return lambda h: send(h, status, data, dict(headers, **{"Content-Type": ctype}))


def truncated(h):
    h.send_response(200)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", "600")
    h.end_headers()
    h.wfile.write(json.dumps(granted()).encode()[:40])
    h.wfile.flush()
    h.close_connection = True


def too_large(h):
    send(h, 200, b"{" + b" " * polar.MAX_BODY_BYTES + b"}")


def hang(h):
    FAKE_RELEASE[0].wait(8)


def slow_drip(h):
    h.wfile.write(b"HTTP/1.1 200 OK\r\n")
    h.wfile.flush()
    end = time.monotonic() + 6
    while time.monotonic() < end and not FAKE_RELEASE[0].is_set():
        try:
            h.wfile.write(b"X-Pad: a\r\n")
            h.wfile.flush()
        except OSError:
            return
        time.sleep(0.2)


def delayed_ok(h):
    time.sleep(0.3)
    send(h, 200, granted())


def close_silently(h):
    h.close_connection = True


def garbage_status(h):
    h.wfile.write(b"HELLO WORLD\r\n\r\n")
    h.close_connection = True


def retry_after_date(h):
    now = time.time()
    send(h, 429, {"detail": "rate limited"}, auto=False,
         headers={"Date": email.utils.formatdate(now, usegmt=True),
                  "Retry-After": email.utils.formatdate(now + 3, usegmt=True)})


def redirect_to(target_base, code):
    return lambda h: send(h, code, b"", {"Location": target_base + polar.PATH})


FAKE_RELEASE = [threading.Event()]

# (name, scenario, expected outcome, expected detail, expected expires_at or ..., expected retry_after or ...)
ANY = object()
MAPPING = [
    # normal
    ("200 documented, expires_at with microseconds Z", json_resp(200, granted()), LV.VALID, "http_200",
     "2027-11-27T09:30:00Z", None),
    ("200 documented, expires_at null", json_resp(200, granted(expires_at=None)), LV.VALID, "http_200", None, None),
    ("200 documented, expires_at +09:00 offset", json_resp(200, granted(expires_at="2027-11-27T09:00:00+09:00")),
     LV.VALID, "http_200", "2027-11-27T00:00:00Z", None),
    ("200 documented, benefit_id in upper case", json_resp(200, granted(benefit_id=BENEFIT.upper())), LV.VALID,
     "http_200", "2027-11-27T09:30:00Z", None),
    ("200 after 0.3 s (within the bound)", delayed_ok, LV.VALID, "http_200", "2027-11-27T09:30:00Z", None),
    # definitive negative
    ("404 documented ResourceNotFound", json_resp(404, {"error": "ResourceNotFound",
                                                       "detail": "License key not found."}),
     LV.INVALID, "http_404", None, None),
    ("404 HTML page (not the documented body)", raw_resp(404, b"<html>Not Found</html>", "text/html"),
     LV.MISCONFIGURED, "http_404_unrecognised", None, None),
    ("404 empty body", raw_resp(404, b""), LV.MISCONFIGURED, "http_404_unrecognised", None, None),
    ("404 JSON with another error", json_resp(404, {"error": "NotFound", "detail": "x"}), LV.MISCONFIGURED,
     "http_404_unrecognised", None, None),
    # transient
    ("429 Retry-After: 2", json_resp(429, {"detail": "Too Many Requests"}, {"Retry-After": "2"}), LV.TRANSIENT,
     "http_429", None, 2.0),
    ("429 Retry-After HTTP-date (+3 s from Date)", retry_after_date, LV.TRANSIENT, "http_429", None, 3.0),
    ("429 without Retry-After", json_resp(429, {"detail": "Too Many Requests"}), LV.TRANSIENT, "http_429", None,
     None),
    ("429 Retry-After unparsable", json_resp(429, {}, {"Retry-After": "soon"}), LV.TRANSIENT, "http_429", None,
     None),
    ("500", raw_resp(500, b"Internal Server Error", "text/plain"), LV.TRANSIENT, "http_5xx", None, None),
    ("502 HTML", raw_resp(502, b"<html>Bad Gateway</html>", "text/html"), LV.TRANSIENT, "http_5xx", None, None),
    ("503 with Retry-After", raw_resp(503, b"", headers={"Retry-After": "5"}), LV.TRANSIENT, "http_5xx", None,
     None),
    ("504", raw_resp(504, b""), LV.TRANSIENT, "http_5xx", None, None),
    ("408", raw_resp(408, b""), LV.TRANSIENT, "http_408", None, None),
    # our side
    ("422 RequestValidationError, Polar's measured shape (echoes the key in `input`)",
     json_resp(422, {"error": "RequestValidationError",
                     "detail": [{"type": "string_type", "loc": ["body", "key"], "msg": "bad", "input": KEY,
                                 "ctx": {"error": "bad"}}]}),
     LV.MISCONFIGURED, "http_422", None, None),
    ("400 BadRequest", json_resp(400, {"error": "BadRequest", "detail": "usage"}), LV.MISCONFIGURED, "http_400",
     None, None),
    ("401", raw_resp(401, b""), LV.MISCONFIGURED, "http_4xx_other", None, None),
    ("403 HTML", raw_resp(403, b"<html>Forbidden</html>", "text/html"), LV.MISCONFIGURED, "http_4xx_other", None,
     None),
    ("201", json_resp(201, granted()), LV.MISCONFIGURED, "http_2xx_other", None, None),
    # malformed 200
    ("200 HTML (not JSON)", raw_resp(200, b"<html>captive portal</html>", "text/html"), LV.TRANSIENT, "bad_json",
     None, None),
    ("200 empty body", raw_resp(200, b""), LV.TRANSIENT, "bad_json", None, None),
    ("200 truncated JSON (connection closed early)", truncated, LV.TRANSIENT, "bad_json", None, None),
    ("200 not UTF-8", raw_resp(200, b"\xff\xfe{}"), LV.TRANSIENT, "bad_json", None, None),
    ("200 larger than 1 MiB", too_large, LV.TRANSIENT, "body_too_large", None, None),
    ("200 JSON array", json_resp(200, [granted()]), LV.MISCONFIGURED, "bad_schema", None, None),
    ("200 JSON string", json_resp(200, "granted"), LV.MISCONFIGURED, "bad_schema", None, None),
    ("200 without status", json_resp(200, without("status")), LV.MISCONFIGURED, "bad_schema", None, None),
    ("200 without expires_at", json_resp(200, without("expires_at")), LV.MISCONFIGURED, "bad_schema", None, None),
    ("200 without benefit_id", json_resp(200, without("benefit_id")), LV.MISCONFIGURED, "bad_schema", None, None),
    ("200 status revoked", json_resp(200, granted(status="revoked")), LV.MISCONFIGURED, "unexpected_status", None,
     None),
    ("200 status null", json_resp(200, granted(status=None)), LV.MISCONFIGURED, "unexpected_status", None, None),
    ("200 other benefit", json_resp(200, granted(benefit_id=OTHER_BENEFIT)), LV.MISCONFIGURED, "benefit_mismatch",
     None, None),
    ("200 expires_at without offset", json_resp(200, granted(expires_at="2027-11-27T00:00:00")), LV.MISCONFIGURED,
     "bad_expires_at", None, None),
    ("200 expires_at date only", json_resp(200, granted(expires_at="2027-11-27")), LV.MISCONFIGURED,
     "bad_expires_at", None, None),
    ("200 expires_at not a date", json_resp(200, granted(expires_at="tomorrow")), LV.MISCONFIGURED,
     "bad_expires_at", None, None),
    ("200 expires_at number", json_resp(200, granted(expires_at=1830000000)), LV.MISCONFIGURED, "bad_expires_at",
     None, None),
    ("200 expires_at 2027-02-30", json_resp(200, granted(expires_at="2027-02-30T00:00:00Z")), LV.MISCONFIGURED,
     "bad_expires_at", None, None),
    # broken HTTP
    ("connection closed without a response", close_silently, LV.TRANSIENT, "connection", None, None),
    ("garbage status line", garbage_status, LV.TRANSIENT, "bad_http", None, None),
]


@contextlib.contextmanager
def captured():
    """Collect everything written to stdout, stderr and the logging system while the block runs."""
    out, err = io.StringIO(), io.StringIO()
    records = []

    class Grab(logging.Handler):
        def emit(self, record):
            records.append(self.format(record))

    root = logging.getLogger()
    handler, old_level = Grab(level=logging.DEBUG), root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            yield lambda: out.getvalue() + err.getvalue() + "\n".join(records)
    finally:
        root.removeHandler(handler)
        root.setLevel(old_level)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        FAKE_RELEASE[0] = threading.Event()
        cls.fake = FakePolar()

    @classmethod
    def tearDownClass(cls):
        FAKE_RELEASE[0].set()
        cls.fake.close()

    def call(self, scenario=None, key=KEY, ref=None, timeout_s=LV.PER_REQUEST_TIMEOUT_S, base=None):
        if scenario is not None:
            self.fake.scenario = scenario
        req = LV.Request(key, REF if ref is None else ref, timeout_s)
        with captured() as text:
            res = LV.validate(req, polar.PolarAdapter(self.fake.base if base is None else base))
            printed = text()
        self.assertNoSecret(res, printed)
        return res

    def assertNoSecret(self, res, printed=""):
        self.assertIsInstance(res, LV.Result)
        for blob in (repr(res), str(res), json.dumps(res.to_dict()), printed):
            self.assertNotIn(KEY, blob)
            self.assertNotIn(EMAIL, blob)
            self.assertNotIn("Customer Name", blob)
        self.assertEqual(set(res.to_dict()), {"outcome", "provider", "detail", "expires_at", "retry_after_s"})
        self.assertFalse(hasattr(res, "key"))


class T4Mapping(Base):
    """End condition 1: each response of the fake server maps to the outcome in §2.1 / §2.2."""

    def test_mapping_table(self):
        rows = []
        for name, scenario, outcome, detail, exp, ra in MAPPING:
            with self.subTest(name):
                before = len(self.fake.requests)
                res = self.call(scenario)
                self.assertEqual(len(self.fake.requests), before + 1, "exactly one request, no retry")
                self.assertEqual((res.outcome, res.detail), (outcome, detail))
                self.assertEqual(res.provider, "polar")
                self.assertEqual(res.expires_at, exp)
                if ra is None:
                    self.assertIsNone(res.retry_after_s)
                else:
                    self.assertAlmostEqual(res.retry_after_s, ra, delta=1.0)
                if outcome != LV.VALID:
                    self.assertIsNone(res.expires_at)
                rows.append({"response": name, "outcome": res.outcome, "detail": res.detail,
                             "expires_at": res.expires_at, "retry_after_s": res.retry_after_s})
        _state["table"].extend(rows)

    def test_malformed_never_valid_or_invalid(self):
        """§2.1: a malformed answer is TRANSIENT or MISCONFIGURED, never VALID (no paid cache from garbage) and
        never INVALID (a paying customer is not dropped to free because of something in between)."""
        for name, _s, outcome, detail, _e, _r in MAPPING:
            if detail in ("bad_json", "body_too_large", "bad_schema", "unexpected_status", "benefit_mismatch",
                          "bad_expires_at", "http_404_unrecognised", "bad_http", "connection"):
                self.assertIn(outcome, (LV.TRANSIENT, LV.MISCONFIGURED), name)

    def test_redirect_not_followed(self):
        other = FakePolar()
        try:
            other.scenario = json_resp(200, granted())
            for code in (301, 302, 303, 307, 308):
                with self.subTest(code=code):
                    res = self.call(redirect_to(other.base, code))
                    self.assertEqual((res.outcome, res.detail), (LV.MISCONFIGURED, "http_3xx"))
            self.assertEqual(other.requests, [], "the key must not be sent to a redirect target")
        finally:
            other.close()


class T4Request(Base):
    """§2.2 / §2.7: what is sent, and only that."""

    def test_request_shape(self):
        os.environ["GITHUB_REPOSITORY"] = "acme-t4/secret-repo"
        os.environ["GITHUB_ACTOR"] = "t4-actor"
        try:
            res = self.call(json_resp(200, granted()))
        finally:
            del os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_ACTOR"]
        self.assertEqual(res.outcome, LV.VALID)
        r = self.fake.requests[-1]
        self.assertEqual((r["method"], r["path"]), ("POST", "/v1/customer-portal/license-keys/validate"))
        body = json.loads(r["body"].decode("utf-8"))
        self.assertEqual(body, {"key": KEY, "organization_id": ORG, "benefit_id": BENEFIT})
        self.assertEqual(r["headers"]["content-type"], "application/json")
        self.assertEqual(r["headers"]["user-agent"], "flagparity-action")
        self.assertNotIn("authorization", r["headers"])
        self.assertLessEqual(set(r["headers"]), {"host", "accept-encoding", "content-length", "content-type",
                                                 "accept", "user-agent"})
        blob = json.dumps(r["headers"]) + r["body"].decode()
        for s in ("acme-t4", "secret-repo", "t4-actor"):
            self.assertNotIn(s, blob)

    def test_production_endpoint_is_never_contacted(self):
        """The default base is Polar production; the guard blocks it at name resolution, so no packet is sent.
        This shows which host/port would be used, and maps a DNS failure to TRANSIENT."""
        before = list(_state["blocked"])
        req = LV.Request(KEY, REF, 5)
        with captured() as text:
            res = LV.validate(req, polar.PolarAdapter())
            printed = text()
        self.assertNoSecret(res, printed)
        self.assertEqual((res.outcome, res.detail), (LV.TRANSIENT, "dns"))
        self.assertEqual(_state["blocked"][len(before):], [("api.polar.sh", 443)])
        res = LV.validate(req, polar.PolarAdapter(polar.SANDBOX))
        self.assertEqual((res.outcome, res.detail), (LV.TRANSIENT, "dns"))
        self.assertEqual(_state["blocked"][-1], ("sandbox-api.polar.sh", 443))


class T4Network(Base):
    """§2.1 / §2.3: timeouts and transport failures; one request is bounded by timeout_s (<= 30 s overall)."""

    def test_hang_is_bounded(self):
        t0 = time.monotonic()
        res = self.call(hang, timeout_s=1.0)
        dt = time.monotonic() - t0
        self.assertEqual((res.outcome, res.detail), (LV.TRANSIENT, "timeout"))
        self.assertGreaterEqual(dt, 0.9)
        self.assertLess(dt, 1.8)

    def test_slow_drip_is_bounded_by_the_total(self):
        """Each read returns within the socket timeout, but the whole exchange may not exceed timeout_s."""
        t0 = time.monotonic()
        res = self.call(slow_drip, timeout_s=1.0)
        dt = time.monotonic() - t0
        self.assertEqual((res.outcome, res.detail), (LV.TRANSIENT, "timeout"))
        self.assertLess(dt, 1.8)

    def test_connection_refused(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        res = self.call(base="http://127.0.0.1:%d" % port)
        self.assertEqual((res.outcome, res.detail), (LV.TRANSIENT, "connection"))

    def test_tls_failure(self):
        """https to the plain-HTTP fake server: the TLS handshake fails."""
        res = self.call(json_resp(200, granted()), base="https://127.0.0.1:%d" % self.fake.port, timeout_s=3)
        self.assertEqual((res.outcome, res.detail), (LV.TRANSIENT, "tls"))

    def test_budget_numbers(self):
        self.assertEqual((LV.PER_REQUEST_TIMEOUT_S, LV.TOTAL_BUDGET_S, LV.MAX_ATTEMPTS), (10.0, 30.0, 3))
        self.assertEqual((LV.BACKOFF_S, LV.RETRY_AFTER_CAP_S, LV.RETRY_JITTER_S), ((1.0, 2.0, 4.0), 10.0, (0.0, 2.0)))
        self.assertEqual(LV.effective_timeout(100), 30.0)
        self.assertEqual(LV.effective_timeout(30), 30.0)
        self.assertEqual(LV.effective_timeout(10), 10.0)
        self.assertEqual(LV.effective_timeout(0.5), 0.5)
        for bad in (0, -1, float("nan"), float("inf"), "10", None, True):
            self.assertIsNone(LV.effective_timeout(bad))


class T4Config(Base):
    """MISCONFIGURED before any request: bad provider_ref, key, timeout or base URL."""

    def test_bad_inputs_send_nothing(self):
        bad = [
            ({"key": ""}, "config_key"), ({"key": None}, "config_key"), ({"key": 12345}, "config_key"),
            ({"ref": {}}, "config_organization_id"),
            ({"ref": {"organization_id": "org-name", "benefit_id": BENEFIT}}, "config_organization_id"),
            ({"ref": {"organization_id": ORG}}, "config_benefit_id"),
            ({"ref": {"organization_id": ORG, "benefit_id": None}}, "config_benefit_id"),
            ({"ref": {"organization_id": ORG, "benefit_id": BENEFIT + "0"}}, "config_benefit_id"),
            ({"timeout_s": 0}, "config_timeout"), ({"timeout_s": float("nan")}, "config_timeout"),
            ({"timeout_s": "10"}, "config_timeout"),
            ({"base": "http://api.polar.sh"}, "config_base_url"),
            ({"base": "https://example.com"}, "config_base_url"),
            ({"base": "https://api.polar.sh.evil.test"}, "config_base_url"),
            ({"base": "https://api.polar.sh/"}, "config_base_url"),
            ({"base": "http://127.0.0.1:1/x"}, "config_base_url"),
            ({"base": "http://u:p@127.0.0.1:1"}, "config_base_url"),
            ({"base": "ftp://127.0.0.1:1"}, "config_base_url"),
            ({"base": "http://127.0.0.1:99999"}, "config_base_url"),
            ({"base": ""}, "config_base_url"),
        ]
        self.fake.scenario = json_resp(200, granted())
        before, blocked = len(self.fake.requests), len(_state["blocked"])
        for kw, detail in bad:
            with self.subTest(kw=repr(kw)):
                res = self.call(**kw)
                self.assertEqual((res.outcome, res.detail), (LV.MISCONFIGURED, detail))
        self.assertEqual(len(self.fake.requests), before)
        self.assertEqual(len(_state["blocked"]), blocked)

    def test_large_timeout_is_clamped(self):
        res = self.call(json_resp(200, granted()), timeout_s=1e9)
        self.assertEqual(res.outcome, LV.VALID)


class T4Interface(unittest.TestCase):
    def test_adapter_exception_is_contained(self):
        class Boom(object):
            provider = "polar"

            def validate(self, req):
                raise RuntimeError("leaky message " + req.key)

        with captured() as text:
            res = LV.validate(LV.Request(KEY, REF), Boom())
            printed = text()
        self.assertEqual((res.outcome, res.detail, res.provider), (LV.MISCONFIGURED, "internal", "polar"))
        self.assertNotIn(KEY, repr(res) + printed)

    def test_adapter_returning_junk(self):
        class Junk(object):
            provider = "polar"

            def validate(self, req):
                return {"outcome": "VALID", "key": req.key}

        res = LV.validate(LV.Request(KEY, REF), Junk())
        self.assertEqual((res.outcome, res.detail), (LV.MISCONFIGURED, "internal"))

    def test_request_does_not_show_the_key(self):
        req = LV.Request(KEY, REF)
        for blob in (repr(req), str(req), "%s" % req, "{}".format(req)):
            self.assertNotIn(KEY, blob)
            self.assertIn("<redacted>", blob)
        with self.assertRaises(TypeError):
            pickle.dumps(req)
        self.assertFalse(hasattr(req, "__dict__"))

    def test_result_rejects_unknown_outcome(self):
        with self.assertRaises(ValueError):
            LV.Result("PAID", "polar", "x")

    def test_parse_datetime(self):
        P = polar.parse_datetime
        self.assertEqual(P("2027-01-01T00:00:00Z"), "2027-01-01T00:00:00Z")
        self.assertEqual(P("2027-01-01T00:00:00.999999Z"), "2027-01-01T00:00:00Z")
        self.assertEqual(P("2027-01-01T00:30:00-05:30"), "2027-01-01T06:00:00Z")
        self.assertEqual(P("2027-01-01T08:00:00+09:00"), "2026-12-31T23:00:00Z")
        for bad in ("2027-01-01T00:00:00", "2027-01-01", "2027-13-01T00:00:00Z", "2027-01-01T24:00:00Z",
                    "2027-01-01T00:00:00+24:00", " 2027-01-01T00:00:00Z", None, 0):
            self.assertIsNone(P(bad), bad)

    def test_adapter_has_no_clock_and_no_output_calls(self):
        """The adapter reads no clock (T-5 decides expiry) and writes nothing (no print, logging, open)."""
        src = ""
        for path in (polar.__file__, LV.__file__):
            with open(path, encoding="utf-8") as fh:
                src += fh.read()
        for forbidden in ("print(", "logging", "open(", "time.time", "datetime.now", "utcnow", "sys.stdout",
                          "sys.stderr", "os.environ", "getenv", "traceback"):
            self.assertNotIn(forbidden, src, forbidden)


class T4ZNoLeak(unittest.TestCase):
    """End condition 2 (in-process part): the key is not in any file written during this module's run, under
    action/ or under the temporary directory (the test table artifact included). The file-system-wide grep with
    FLAGPARITY_TEST_KEY_SENTINEL is in BUSINESS-PHASE2-3.md §2.2."""

    def test_zz_no_key_on_disk(self):
        table = os.path.join(_state["tmp"], "t4-table.json")
        with open(table, "w", encoding="utf-8") as fh:
            json.dump(_state["table"], fh, indent=1, ensure_ascii=False)
        dst = os.environ.get("FLAGPARITY_TEST_T4_TABLE")
        if dst:
            shutil.copyfile(table, dst)
        needle = KEY.encode()
        hits, scanned = [], 0
        roots = [ACTION, _state["tmp"], tempfile.gettempdir()]
        for root in roots:
            for d, dirs, files in os.walk(root):
                for f in files:
                    p = os.path.join(d, f)
                    try:
                        if root != ACTION and os.path.getmtime(p) < _state["start"] - 1:
                            continue
                        if os.path.islink(p) or not os.path.isfile(p) or os.path.getsize(p) > 64 << 20:
                            continue
                        with open(p, "rb") as fh:
                            data = fh.read()
                    except OSError:
                        continue
                    scanned += 1
                    if needle in data:
                        hits.append(p)
        self.assertEqual(hits, [])
        self.assertGreater(scanned, 0)
        self.assertTrue(os.path.isfile(table))


if __name__ == "__main__":
    unittest.main()
