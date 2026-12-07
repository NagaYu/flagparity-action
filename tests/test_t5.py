"""T-5 tests (business Phase 2, part 4): the licence step wired into the Action -- key normalisation (J-51), the
§2.5 state machine with the clock given from outside (J-44), retries within R-3's budget (J-47), the licence cache
carried by actions/cache (§2.4), the 30-day notice (J-16), the paid work directory clean-up (J-38), the removal of
the J-1 test hook, and the key-leak checks over the whole Action (BUSINESS-PHASE2-4.md).

  FLAGPARITY_TEST_PYTHON=/path/to/python3.12  python3 -m unittest discover -s action/tests -v

Every licence state is made from a fake Polar server on 127.0.0.1 and cache entries only (licence_harness). The
in-process tests run under a name-resolution guard that lets only loopback through (as in test_t4).
"""
import datetime as _dt
import io
import json
import os
import re
import socket
import sys
import tempfile
import threading
import time
import unittest
import contextlib

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
import licence_harness as H  # noqa: E402
import test_action as TA  # noqa: E402
from test_action import WS, act, cli_reference  # noqa: E402
from wrapper import licence as L  # noqa: E402
from wrapper import licence_config, licence_state as LS, licence_verify as LV, polar, render  # noqa: E402

ACTION = TA.ACTION
UTC = _dt.timezone.utc
T0 = _dt.datetime(2026, 11, 27, 12, 0, 0, tzinfo=UTC)
THREE = sorted(TA.FIVE)[:3]
HOOK = "FLAGPARITY_TEST_" + "LICENCE_STATE"  # built from parts so that this file does not contain it
LOOPBACK = ("127.0.0.1", "localhost", "::1")
_START = time.time()
_RUNS = []  # every Action run report of this module, for the leak scan


def tearDownModule():
    TA.tearDownModule()


def run_row(name, inputs=None, **kw):
    rep = act(inputs if inputs is not None else {"files": "\n".join(THREE)}, name, **kw)
    _RUNS.append(rep)
    return rep


def licence_json(rep):
    with open(os.path.join(rep["work_snapshot"], "licence.json"), encoding="utf-8") as fh:
        return json.load(fh)


# ---------------------------------------------------------------------------------------------- fakes
class FakeClock(object):
    def __init__(self, now=T0):
        self.t, self.m, self.sleeps = now, 1000.0, []

    def now(self):
        return self.t

    def monotonic(self):
        return self.m

    def sleep(self, s):
        self.sleeps.append(s)
        self.advance(s)

    def advance(self, s):
        self.m += s
        self.t += _dt.timedelta(seconds=s)


class FixedRng(object):
    def __init__(self, value):
        self.value = value

    def uniform(self, a, b):
        return min(max(self.value, a), b)


class Script(object):
    """verify(timeout_s): returns the scripted Results in order; each takes `cost` seconds of the fake clock
    (a timeout takes the whole bound it was given)."""

    def __init__(self, clock, results, cost=0.1):
        self.clock, self.results, self.cost, self.timeouts = clock, list(results), cost, []

    def __call__(self, timeout_s):
        self.timeouts.append(timeout_s)
        r = self.results.pop(0)
        self.clock.advance(timeout_s if r.detail == "timeout" else min(self.cost, timeout_s))  # bounded, as the adapter
        return r


def R(outcome, detail, expires_at=None, retry_after_s=None):
    return LV.Result(outcome, "polar", detail, expires_at, retry_after_s)


VALID_FAR = R(LV.VALID, "http_200", "2027-11-27T00:00:00Z")
INVALID = R(LV.INVALID, "http_404")
T5XX = R(LV.TRANSIENT, "http_5xx")
TIMEOUT = R(LV.TRANSIENT, "timeout")
MISCONF = R(LV.MISCONFIGURED, "http_422")
KEY = "unit-test-key-not-a-secret"
KH = L.key_hash("polar", H.ORG, KEY)


def rec(state, outcome, checked, last_valid, expires):
    f = lambda t: t if (t is None or isinstance(t, str)) else L.fmt(t)  # noqa: E731
    return {"schema": L.CACHE_SCHEMA, "key_hash": KH, "provider": "polar", "state": state, "outcome": outcome,
            "checked_at": f(checked), "last_valid_at": f(last_valid), "expires_at": f(expires)}


def decide(record, results, now=T0, rng=None):
    clock = FakeClock(now)
    script = Script(clock, results)
    d = L.decide(KEY, record, script, clock, rng or FixedRng(0.0), "polar", H.ORG)
    return d, script, clock


D, HR = _dt.timedelta(days=1), _dt.timedelta(hours=1)


# ---------------------------------------------------------------------------------------------- unit: key
class T5Key(unittest.TestCase):
    def test_normalisation_j51(self):
        for raw in (KEY, KEY + "\n", KEY + "\r\n", "  " + KEY + "\t", "\n" + KEY + " \n\n", "　" + KEY):
            self.assertEqual(L.normalise_key(raw), KEY, repr(raw))
            self.assertEqual(L.key_hash("polar", H.ORG, L.normalise_key(raw)), KH)
        for raw in ("", " ", "\n", "\r\n\t ", None):
            self.assertEqual(L.normalise_key(raw), "")
            self.assertEqual(L.decide(L.normalise_key(raw), None, None, FakeClock()).doc, LS.free_no_key())
        self.assertEqual(L.normalise_key("a b"), "a b")  # inner whitespace is kept

    def test_cache_key_shape(self):
        primary, prefix = L.cache_keys(KH, T0)
        self.assertEqual(prefix, "flagparity-lic-v1-%s-" % KH[:32])
        self.assertEqual(primary, prefix + "20261127")
        self.assertNotEqual(L.key_hash("polar", H.ORG, KEY), L.key_hash("polar", None, KEY))
        self.assertNotEqual(L.key_hash("polar", H.ORG, KEY), L.key_hash("dodo", H.ORG, KEY))


# ---------------------------------------------------------------------------------------------- unit: §2.5
class T5StateMachine(unittest.TestCase):
    """Every row of §2.5, with the boundaries, on a fake clock."""

    def check(self, d, state, row, saved, n_calls, script):
        self.assertEqual((d.doc["state"], d.row), (state, row))
        self.assertEqual(d.record is not None, saved)
        self.assertEqual(len(script.timeouts), n_calls)
        LS.validate(d.doc)
        if d.record:
            self.assertEqual(set(d.record), set(L._RECORD_FIELDS))
            self.assertEqual(d.record["state"], state)
            self.assertIsNotNone(L.validate_record(d.record, KH, "polar"))

    def test_row2_cached(self):
        d, s, _ = decide(rec("PAID_VERIFIED", "VALID", T0 - 23 * HR, T0 - 23 * HR, "2027-11-27T00:00:00Z"), [])
        self.check(d, "PAID_CACHED", 2, False, 0, s)
        self.assertEqual(d.doc["expires_at"], "2027-11-27T00:00:00Z")
        # 24 h exactly is no longer fresh; a last_valid_at in the future is not fresh either
        for lv in (T0 - 24 * HR, T0 + HR):
            d, s, _ = decide(rec("PAID_VERIFIED", "VALID", lv, lv, "2027-11-27T00:00:00Z"), [VALID_FAR])
            self.check(d, "PAID_VERIFIED", 4, True, 1, s)
        # fresh, but the expiry has come: asked again (rows 4-9)
        d, s, _ = decide(rec("PAID_VERIFIED", "VALID", T0 - HR, T0 - HR, T0), [INVALID])
        self.check(d, "PAID_EXPIRY_GRACE", 5, True, 1, s)

    def test_row3_negative_cache(self):
        d, s, _ = decide(rec("FREE_INVALID", "INVALID", T0 - 23 * HR, None, None), [VALID_FAR])
        self.check(d, "FREE_INVALID", 3, False, 0, s)
        self.assertIsNone(d.doc["expires_at"])
        d, s, _ = decide(rec("FREE_EXPIRED", "INVALID", T0 - HR, T0 - 40 * D, T0 - 20 * D), [VALID_FAR])
        self.check(d, "FREE_EXPIRED", 3, False, 0, s)
        # a grace record is re-evaluated against the clock (it can end inside the 24 h)
        d, s, _ = decide(rec("PAID_EXPIRY_GRACE", "INVALID", T0 - HR, T0 - 20 * D, T0 - 3 * D), [])
        self.check(d, "PAID_EXPIRY_GRACE", 3, False, 0, s)
        d, s, _ = decide(rec("PAID_EXPIRY_GRACE", "INVALID", T0 - HR, T0 - 20 * D, T0 - 14 * D), [])
        self.check(d, "FREE_EXPIRED", 3, False, 0, s)
        # 24 h old: asked again
        d, s, _ = decide(rec("FREE_INVALID", "INVALID", T0 - 24 * HR, None, None), [VALID_FAR])
        self.check(d, "PAID_VERIFIED", 4, True, 1, s)

    def test_row4_verified(self):
        for exp in ("2027-11-27T00:00:00Z", None, L.fmt(T0 + _dt.timedelta(seconds=1))):
            d, s, _ = decide(None, [R(LV.VALID, "http_200", exp)])
            self.check(d, "PAID_VERIFIED", 4, True, 1, s)
            self.assertEqual((d.record["outcome"], d.record["last_valid_at"], d.record["expires_at"]),
                             ("VALID", L.fmt(T0), exp))

    def test_row5_expired_valid_or_invalid(self):
        # VALID but expires_at <= now (J-44: decided here, not in the adapter)
        for exp, state in ((T0, "PAID_EXPIRY_GRACE"), (T0 - 14 * D + _dt.timedelta(seconds=1), "PAID_EXPIRY_GRACE"),
                           (T0 - 14 * D, "FREE_EXPIRED"), (T0 - 100 * D, "FREE_EXPIRED")):
            d, s, _ = decide(None, [R(LV.VALID, "http_200", L.fmt(exp))])
            self.check(d, state, 5, True, 1, s)
        # INVALID with the record's expires_at <= now: grace, then expired; last_valid_at is carried over
        old = rec("PAID_VERIFIED", "VALID", T0 - 5 * D, T0 - 5 * D, T0 - 3 * D)
        d, s, _ = decide(old, [INVALID])
        self.check(d, "PAID_EXPIRY_GRACE", 5, True, 1, s)
        self.assertEqual((d.record["outcome"], d.record["last_valid_at"], d.record["expires_at"]),
                         ("INVALID", old["last_valid_at"], old["expires_at"]))
        d, s, _ = decide(rec("PAID_VERIFIED", "VALID", T0 - 30 * D, T0 - 30 * D, T0 - 14 * D), [INVALID])
        self.check(d, "FREE_EXPIRED", 5, True, 1, s)

    def test_row6_invalid(self):
        for record in (None, rec("PAID_VERIFIED", "VALID", T0 - 2 * D, T0 - 2 * D, T0 + D),
                       rec("PAID_VERIFIED", "VALID", T0 - 2 * D, T0 - 2 * D, None)):
            d, s, _ = decide(record, [INVALID])
            self.check(d, "FREE_INVALID", 6, True, 1, s)
            self.assertIsNone(d.doc["expires_at"])  # a revoked key shows no expiry

    def test_rows7_8_9_no_answer(self):
        stale = lambda exp: rec("PAID_VERIFIED", "VALID", T0 - 30 * D, T0 - 30 * D, exp)  # noqa: E731
        for res, n, cause in ((T5XX, 3, "no_answer"), (MISCONF, 1, "action_side")):
            results = [res] * n
            d, s, _ = decide(stale(T0 - 14 * D), list(results))
            self.check(d, "FREE_EXPIRED", 7, False, n, s)
            d, s, _ = decide(stale(T0 - 14 * D + _dt.timedelta(seconds=1)), list(results))
            self.check(d, "PAID_EXPIRY_GRACE", 8, False, n, s)
            d, s, _ = decide(stale(T0), list(results))
            self.check(d, "PAID_EXPIRY_GRACE", 8, False, n, s)
            for record in (None, stale(T0 + D), stale(None)):
                d, s, _ = decide(record, list(results))
                self.check(d, "PAID_UNVERIFIED", 9, False, n, s)
                self.assertEqual(d.doc["unverified_cause"], cause)

    def test_record_of_another_key_is_ignored(self):
        other = dict(rec("PAID_VERIFIED", "VALID", T0 - HR, T0 - HR, None), key_hash="0" * 64)
        d, s, _ = decide(other, [INVALID])
        self.check(d, "FREE_INVALID", 6, True, 1, s)

    def test_record_validation(self):
        good = rec("PAID_VERIFIED", "VALID", T0 - HR, T0 - HR, None)
        self.assertEqual(L.validate_record(good, KH, "polar"), good)
        bad = [dict(good, schema="x"), dict(good, key_hash="0" * 64), dict(good, provider="dodo"),
               dict(good, extra=1), dict(good, state="PAID_CACHED"), dict(good, outcome="TRANSIENT"),
               dict(good, checked_at="2026-11-27"), dict(good, last_valid_at=None),
               dict(good, expires_at="tomorrow"), dict(good, state="PAID_EXPIRY_GRACE"),
               dict(rec("FREE_INVALID", "INVALID", T0, None, None), state="PAID_VERIFIED"), [], "x", None]
        for b in bad:
            self.assertIsNone(L.validate_record(b, KH, "polar"), b)
        d = dict(good)
        del d["expires_at"]
        self.assertIsNone(L.validate_record(d, KH, "polar"))

    def test_notice_j16(self):
        for delta, want in ((30 * D, 30), (30 * D + _dt.timedelta(seconds=1), None), (10 * D + 12 * HR, 10),
                            (HR, 0), (_dt.timedelta(seconds=1), 0)):
            d, _, _ = decide(None, [R(LV.VALID, "http_200", L.fmt(T0 + delta))])
            self.assertEqual(d.doc["expiry_notice_days"], want, delta)
        d, _, _ = decide(rec("PAID_VERIFIED", "VALID", T0 - HR, T0 - HR, T0 + 5 * D), [])
        self.assertEqual((d.doc["state"], d.doc["expiry_notice_days"]), ("PAID_CACHED", 5))
        d, _, _ = decide(rec("PAID_VERIFIED", "VALID", T0 - 2 * D, T0 - 2 * D, T0 + 5 * D), [T5XX] * 3)
        self.assertEqual((d.doc["state"], d.doc["expiry_notice_days"]), ("PAID_UNVERIFIED", 5))
        d, _, _ = decide(None, [R(LV.VALID, "http_200", L.fmt(T0 - D))])
        self.assertEqual((d.doc["state"], d.doc["expiry_notice_days"]), ("PAID_EXPIRY_GRACE", None))
        d, _, _ = decide(None, [R(LV.VALID, "http_200", None)])
        self.assertIsNone(d.doc["expiry_notice_days"])
        text = render.banner(LS.make("PAID_VERIFIED", "2026-12-07T13:00:00Z", "abcdef01", 10), "paid")
        self.assertIn("**The FlagParity licence expires on 2026-12-07** (in 10 days)", text)
        self.assertIn("(in less than a day)", render.banner(LS.make("PAID_CACHED", "2026-11-28T00:00:00Z", None, 0), "paid"))
        self.assertNotIn("expires on", render.banner(LS.make("PAID_VERIFIED", "2027-11-27T00:00:00Z"), "paid"))
        g = render.banner(LS.make("PAID_EXPIRY_GRACE", "2026-11-20T00:00:00Z", None, None, "no_answer"), "paid")
        self.assertIn("(until 2026-12-04)", g)
        self.assertIn("could not be re-checked on this run", g)


# ---------------------------------------------------------------------------------------------- unit: retries
class T5Retries(unittest.TestCase):
    """§2.3 / R-3 / J-47 on a fake clock: 3 attempts, 30 s in all, the time left passed as each request's bound."""

    def run_script(self, results, rng=None, cost=0.1):
        clock = FakeClock()
        script = Script(clock, results, cost)
        start = clock.monotonic()
        res, attempts = L.verify_with_retries(script, clock, rng or FixedRng(0.0))
        return res, script, clock, clock.monotonic() - start, attempts

    def test_timeouts_use_the_time_left(self):
        res, s, c, spent, _ = self.run_script([TIMEOUT] * 3)
        self.assertEqual(res.detail, "timeout")
        self.assertEqual(s.timeouts, [10.0, 10.0, 7.0])   # 30 - 10 - 1 - 10 - 2 = 7
        self.assertEqual(c.sleeps, [1.0, 2.0])
        self.assertAlmostEqual(spent, 30.0)

    def test_5xx_backoff(self):
        res, s, c, spent, attempts = self.run_script([T5XX, T5XX, VALID_FAR])
        self.assertEqual(res, VALID_FAR)
        self.assertEqual(c.sleeps, [1.0, 2.0])
        self.assertEqual([a[0] for a in attempts], ["http_5xx", "http_5xx", "http_200"])
        res, s, c, _, _ = self.run_script([T5XX] * 3)
        self.assertEqual((res.detail, len(s.timeouts)), ("http_5xx", 3))

    def test_429_retry_after_capped_plus_jitter(self):
        res, s, c, _, _ = self.run_script([R(LV.TRANSIENT, "http_429", retry_after_s=3.0), VALID_FAR], FixedRng(1.5))
        self.assertEqual(c.sleeps, [4.5])
        res, s, c, _, _ = self.run_script([R(LV.TRANSIENT, "http_429", retry_after_s=20.0), VALID_FAR], FixedRng(2.0))
        self.assertEqual(c.sleeps, [12.0])                 # min(20, 10) + 2
        res, s, c, _, _ = self.run_script([R(LV.TRANSIENT, "http_429", retry_after_s=100.0), VALID_FAR], FixedRng(2.0))
        self.assertEqual((c.sleeps, len(s.timeouts)), ([], 1))  # J-78: longer than the budget left -> stop
        res, s, c, _, _ = self.run_script([R(LV.TRANSIENT, "http_429"), VALID_FAR], FixedRng(2.0))
        self.assertEqual(c.sleeps, [1.0])                  # no Retry-After: backoff (J-60)

    def test_wait_beyond_budget_stops(self):
        # 429 Retry-After 10 + jitter 2 twice: 0.1 + 12 + 0.1 + 12 = 24.2; a third wait does not happen anyway, and
        # a long first request leaves no room for the wait
        res, s, c, spent, _ = self.run_script([R(LV.TRANSIENT, "http_429", retry_after_s=10.0)] * 3, FixedRng(2.0))
        self.assertEqual(len(s.timeouts), 3)
        self.assertLessEqual(spent, 30.0)
        self.assertAlmostEqual(s.timeouts[2], 5.8)          # 30 - 24.2 left: the third request gets only that
        # requests that use their whole 10 s bound: 10 + 12 + 8 = 30, and no third request (no time left for it)
        res, s, c, spent, _ = self.run_script([R(LV.TRANSIENT, "http_429", retry_after_s=10.0)] * 3, FixedRng(2.0),
                                              cost=10.0)
        self.assertEqual((s.timeouts, c.sleeps), ([10.0, 8.0], [12.0]))
        self.assertAlmostEqual(spent, 30.0)

    def test_no_retry_for_definitive_or_misconfigured(self):
        for r in (VALID_FAR, INVALID, MISCONF):
            res, s, c, _, _ = self.run_script([r])
            self.assertEqual((res, len(s.timeouts), c.sleeps), (r, 1, []))

    def test_never_more_than_three_or_thirty(self):
        import random
        rnd = random.Random(20261127)
        for _ in range(300):
            results = [rnd.choice([TIMEOUT, T5XX, R(LV.TRANSIENT, "http_429", retry_after_s=rnd.choice([None, 0.0, 5.0, 60.0])),
                                   R(LV.TRANSIENT, "dns")]) for _ in range(3)]
            res, s, c, spent, _ = self.run_script(results, FixedRng(rnd.uniform(0, 2)), cost=rnd.uniform(0, 9))
            self.assertLessEqual(len(s.timeouts), 3)
            self.assertLessEqual(spent, 30.0 + 1e-9)
            self.assertTrue(all(0 < t <= 10.0 for t in s.timeouts))


# ---------------------------------------------------------------------------------------------- unit: production build
# The identifiers set by T-9 (BZ-11): the owner's Polar organisation "FlagParity" and its licence-key benefit.
T9_ORG = "f87072bf-f8f4-4eac-9a7d-856f46d5bebe"
T9_BENEFIT = "d16a1a6b-0a36-4d98-b99a-f876276f32ee"
OTHER_ORG = "0b1c2d3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e"
OTHER_BENEFIT = "3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f"


class ModelPolar(polar.PolarAdapter):
    """The shipped adapter with only the HTTP exchange replaced (no socket is opened): it records each request body
    and answers like Polar's validate endpoint, which looks a key up within the organisation_id and benefit_id it is
    given. `issued` maps a key to the (organization_id, benefit_id) it was issued under; a key not issued under the
    requested pair gets the documented 404 ResourceNotFound."""

    def __init__(self, base_url, issued):
        polar.PolarAdapter.__init__(self, base_url)
        self.issued, self.bodies = issued, []

    def _exchange(self, ep, body, timeout):
        self.bodies.append((ep, json.loads(body.decode("utf-8"))))
        b = self.bodies[-1][1]
        if self.issued.get(b["key"]) == (b["organization_id"], b["benefit_id"]):
            doc = H.granted(b["key"], None)
            doc.update(organization_id=b["organization_id"], benefit_id=b["benefit_id"])
            return 200, {}, json.dumps(doc).encode("utf-8")
        return 404, {}, json.dumps(H.NOT_FOUND).encode("utf-8")


class T5ProductionBuild(unittest.TestCase):
    """The shipped licence_config: Polar production only (J-48), with the T-9 identifiers (BZ-11). Requests are made
    against ModelPolar (the HTTP exchange replaced) under a guard that blocks every non-loopback name lookup, so no
    test here reaches the network."""

    def setUp(self):
        self.blocked, self.orig = [], socket.getaddrinfo

        def guard(host, *a, **kw):
            h = host.decode() if isinstance(host, bytes) else host
            if h not in LOOPBACK:
                self.blocked.append(h)
                raise socket.gaierror(socket.EAI_NONAME, "blocked by the T-5 test guard")
            return self.orig(host, *a, **kw)
        socket.getaddrinfo = guard

    def tearDown(self):
        socket.getaddrinfo = self.orig

    def run_shipped(self, issued, ref=None):
        adapter = ModelPolar(licence_config.adapter().base_url, issued)
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                doc, save = L.run(KEY + "\n", tmp, "", adapter,
                                  licence_config.provider_ref() if ref is None else ref, FakeClock(), FixedRng(0))
            self.assertEqual(os.listdir(tmp), [L.RECORD_NAME] if save else [])
            record = None
            if save:
                with open(os.path.join(tmp, L.RECORD_NAME), encoding="utf-8") as fh:
                    record = json.load(fh)
        self.assertEqual(self.blocked, [])
        self.assertNotIn(KEY, out.getvalue())
        return doc, record, adapter.bodies

    def test_endpoint_is_production_only(self):
        self.assertEqual(licence_config.BASE_URL, polar.PRODUCTION)
        self.assertEqual(licence_config.adapter().base_url, "https://api.polar.sh")
        for mod in ("licence_config.py", "licence.py", "licence_state.py", "polar.py", "licence_verify.py"):
            with open(os.path.join(ACTION, "wrapper", mod), encoding="utf-8") as fh:
                src = fh.read()
            for bad in ("os.environ", "getenv", "print(", "logging", "sys.stdout", "sys.stderr", "traceback"):
                self.assertNotIn(bad, src, (mod, bad))
        with open(os.path.join(ACTION, "action.yml"), encoding="utf-8") as fh:
            self.assertNotIn("sandbox", fh.read().lower())

    def test_t9_identifiers_are_set(self):
        """T-9 (BZ-11): the owner's organisation and benefit, as the only identifiers of the build."""
        self.assertEqual((licence_config.ORGANIZATION_ID, licence_config.BENEFIT_ID), (T9_ORG, T9_BENEFIT))
        self.assertEqual(licence_config.provider_ref(), {"organization_id": T9_ORG, "benefit_id": T9_BENEFIT})
        self.assertNotEqual((T9_ORG, T9_BENEFIT), (H.ORG, H.BENEFIT))  # the test copy's identifiers are others
        with open(os.path.join(ACTION, "wrapper", "licence_config.py"), encoding="utf-8") as fh:
            src = fh.read()
        self.assertNotIn("= None", src)
        self.assertNotIn("UNSET", src)

    def test_shipped_build_sends_the_t9_identifiers(self):
        """The request of the shipped build goes to Polar production and carries exactly the key and the T-9
        organization_id and benefit_id; a key issued under them is PAID_VERIFIED."""
        doc, record, bodies = self.run_shipped({KEY: (T9_ORG, T9_BENEFIT)})
        self.assertEqual(len(bodies), 1)
        ep, body = bodies[0]
        self.assertEqual(ep, ("https", "api.polar.sh", 443))
        self.assertEqual(body, {"key": KEY, "organization_id": T9_ORG, "benefit_id": T9_BENEFIT})
        self.assertEqual((doc["state"], doc["unverified_cause"]), ("PAID_VERIFIED", None))
        self.assertEqual(record["key_hash"], L.key_hash("polar", T9_ORG, KEY))  # J-57: hash bound to the T-9 org
        self.assertEqual(record["outcome"], LV.VALID)

    def test_key_of_other_organisation_or_benefit_does_not_open_paid(self):
        """A key issued under another organisation, another benefit, or both is looked up under the T-9 pair, not
        found (404), and gives FREE_INVALID: no paid feature opens. The request still carries the T-9 pair."""
        for issued_under in ((OTHER_ORG, T9_BENEFIT), (T9_ORG, OTHER_BENEFIT), (OTHER_ORG, OTHER_BENEFIT)):
            with self.subTest(issued_under=issued_under):
                doc, record, bodies = self.run_shipped({KEY: issued_under})
                self.assertEqual([b for _, b in bodies],
                                 [{"key": KEY, "organization_id": T9_ORG, "benefit_id": T9_BENEFIT}])
                self.assertEqual(doc["state"], "FREE_INVALID")
                self.assertIn(doc["state"], LS.FREE_STATES)
                self.assertEqual(record["outcome"], LV.INVALID)

    def test_unconfigured_ref_sends_nothing(self):
        """J-55, unchanged: with an identifier missing the adapter makes no request and a key gives PAID_UNVERIFIED /
        action_side (the shipped build no longer has this ref; it is passed in here)."""
        for ref in ({"organization_id": None, "benefit_id": None}, {"organization_id": T9_ORG, "benefit_id": None},
                    {"organization_id": None, "benefit_id": T9_BENEFIT}):
            with self.subTest(ref=ref):
                doc, record, bodies = self.run_shipped({KEY: (T9_ORG, T9_BENEFIT)}, ref=ref)
                self.assertEqual(bodies, [])
                self.assertEqual((doc["state"], doc["unverified_cause"], record),
                                 ("PAID_UNVERIFIED", "action_side", None))


# ---------------------------------------------------------------------------------------------- Action: §2.5 rows
ROWS = [  # (row, scenario, state, requests, saved, unverified_cause)
    ("1", None, "FREE_NO_KEY", 0, None, None),
    ("2", "row2", "PAID_CACHED", 0, False, None),
    ("3", "row3-invalid", "FREE_INVALID", 0, False, None),
    ("3", "row3-expired", "FREE_EXPIRED", 0, False, None),
    ("4", "row4", "PAID_VERIFIED", 1, True, None),
    ("5", "row5-valid-grace", "PAID_EXPIRY_GRACE", 1, True, None),
    ("5", "row5-valid-expired", "FREE_EXPIRED", 1, True, None),
    ("5", "row5-invalid-grace", "PAID_EXPIRY_GRACE", 1, True, None),
    ("5", "row5-invalid-expired", "FREE_EXPIRED", 1, True, None),
    ("6", "row6", "FREE_INVALID", 1, True, None),
    ("7", "row7", "FREE_EXPIRED", 3, False, "no_answer"),
    ("8", "row8", "PAID_EXPIRY_GRACE", 3, False, "no_answer"),
    ("9", "row9-transient", "PAID_UNVERIFIED", 3, False, "no_answer"),
    ("9", "row9-misconfigured", "PAID_UNVERIFIED", 1, False, "action_side"),
]
MEASURED = []  # (row, scenario, state, requests, cache events, exit code, seconds): for BUSINESS-PHASE2-4.md


class T5ActionRows(unittest.TestCase):
    """End condition 1: every row of §2.5 as an Action run, from the fake server and cache material only.
    End condition 4: in every state the verdict JSON is byte-identical to the CLI."""

    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as tmp:
            cls.ref = cli_reference(THREE, os.path.join(tmp, "ref.json"))
        cls.reps, cls.asked = {}, {}
        srv = H.server()
        for row, name, state, n, saved, cause in ROWS:
            k = H.key(name) if name else None
            before = srv.count(k) if k else 0
            t = time.monotonic()
            rep = run_row(name)
            cls.reps[name] = (rep, time.monotonic() - t)
            cls.asked[name] = (srv.count(k) if k else 0) - before

    def test_rows(self):
        srv = H.server()
        for row, name, state, n, saved, cause in ROWS:
            rep, secs = self.reps[name]
            k = H.key(name) if name else None
            with self.subTest(row=row, scenario=name):
                self.assertEqual(rep["outputs"]["licence-state"], state)
                doc = licence_json(rep)
                LS.validate(doc)
                self.assertEqual(doc["state"], state)
                self.assertEqual(doc["unverified_cause"], cause)
                self.assertEqual(doc["key_hash_prefix"], H.khash(k)[:8] if k else None)
                self.assertEqual(self.asked[name], n)
                # paid: the default gate (all five classes) decides the exit code; free: always 0 (R-5, R-7)
                self.assertEqual(rep["exit_code"], 1 if rep["outputs"]["gate"] == "fail" else 0)
                ops = [(e["op"], e.get("saved")) for e in rep["cache_events"]]
                if saved is None:
                    self.assertEqual(ops, [])
                else:
                    self.assertEqual(ops, [("restore", None)] + ([("save", True)] if saved else []))
                    if saved:
                        primary = rep["step_outputs"]["licence-prep"]["cache-key"]
                        with open(os.path.join(rep["cache_store"], primary, "data", L.RECORD_NAME), encoding="utf-8") as fh:
                            stored = json.load(fh)
                        self.assertEqual(stored["state"], state)
                        self.assertEqual(stored["key_hash"], H.khash(k))
                mode = LS.mode(doc)
                if mode == "paid":
                    with open(rep["outputs"]["verdict-path"], "rb") as fh:
                        self.assertEqual(fh.read(), self.ref, "I-1 " + name)
                    self.assertIn(rep["outputs"]["gate"], ("pass", "fail"))
                else:
                    self.assertEqual({k2: v for k2, v in rep["outputs"].items() if v}, {"licence-state": state})
                MEASURED.append((row, name, state, self.asked[name],
                                 ",".join("%s%s" % (op, "" if s is None else ("=saved" if s else "=not-saved"))
                                          for op, s in ops) or "-", rep["exit_code"], round(secs, 1)))

    def test_banners(self):
        s = lambda name: self.reps[name][0]["summary"]  # noqa: E731
        self.assertIn("reason: no licence key", s(None))
        self.assertIn("**FlagParity — paid licence** (state `PAID_CACHED`", s("row2"))
        self.assertIn("was not found, was revoked or was disabled", s("row3-invalid"))
        self.assertIn("grace period has ended", s("row7"))
        self.assertIn("could not be re-checked on this run", s("row8"))
        self.assertIn("did not answer in time", s("row9-transient"))
        self.assertIn("problem on the Action's side (not your key)", s("row9-misconfigured"))
        anns = [a["message"] for a in self.reps["row9-misconfigured"][0]["annotations"]]
        self.assertTrue(any("Action's side" in m for m in anns))

    def test_i1_free_states_stop_after_detect(self):
        """Free states write no verdict output; the verdict file the detector wrote is the CLI's bytes too."""
        for row, name, state, n, saved, cause in ROWS:
            if state in LS.FREE_STATES:
                rep = run_row(name, stop_after="detect")
                with open(os.path.join(rep["work"], "verdicts.json"), "rb") as fh:
                    self.assertEqual(fh.read(), self.ref, name)
                self.assertEqual(licence_json(rep)["state"], state)

    def test_cache_round_trip(self):
        """The record saved by one run is what the next run restores (through the actions/cache emulation)."""
        srv = H.server()
        for name, first, second in (("row4", "PAID_VERIFIED", "PAID_CACHED"), ("row6", "FREE_INVALID", "FREE_INVALID"),
                                    ("row5-invalid-grace", "PAID_EXPIRY_GRACE", "PAID_EXPIRY_GRACE")):
            args = H.scenario(name)
            a = TA.run_local.run(WS, TA.action_python(), {}, **args)
            n1 = srv.count(args["licence_key"])
            b = TA.run_local.run(WS, TA.action_python(), {}, **args)
            _RUNS.extend([a, b])
            self.assertEqual((a["outputs"]["licence-state"], b["outputs"]["licence-state"]), (first, second), name)
            self.assertEqual(srv.count(args["licence_key"]), n1, name)           # the second run asked nothing
            self.assertEqual(b["cache_events"], [{"op": "restore", "key": a["cache_events"][0]["key"],
                                                  "matched": a["cache_events"][0]["key"], "hit": "true"}])

    def test_on_licence_loss_fail_from_cache(self):
        rep = run_row("row3-invalid", {"files": "flags/flagd-0003.json", "on-licence-loss": "fail"})
        self.assertEqual((rep["outputs"]["licence-state"], rep["exit_code"]), ("FREE_INVALID", 1))

    def test_notice_in_summary(self):
        rep = run_row("notice", {})
        self.assertEqual(rep["outputs"]["licence-state"], "PAID_VERIFIED")
        self.assertRegex(rep["summary"], r"\*\*The FlagParity licence expires on \d{4}-\d{2}-\d{2}\*\* \(in 10 days\)")
        self.assertEqual(licence_json(rep)["expiry_notice_days"], 10)

    def test_whitespace_in_secret_j51(self):
        srv = H.server()
        base = H.scenario("paid-verified")
        k = base["licence_key"]
        for raw in (k + "\n", k + "\r\n", "  %s\t\n" % k):
            n0 = srv.count(k)
            args = dict(base, licence_key=raw, cache_store=H.new_store())
            rep = TA.run_local.run(WS, TA.action_python(), {}, **args)
            _RUNS.append(rep)
            self.assertEqual(rep["outputs"]["licence-state"], "PAID_VERIFIED", repr(raw[-2:]))
            self.assertEqual(srv.count(k), n0 + 1)  # Polar received the stripped key
            self.assertEqual(licence_json(rep)["key_hash_prefix"], H.khash(k)[:8])
            self.assertEqual(rep["step_outputs"]["licence-prep"]["cache-key"][:51],
                             "flagparity-lic-v1-%s-" % H.khash(k)[:32])

    def test_j38_paid_work_dir_removed(self):
        rep, _ = self.reps["row4"]
        self.assertFalse(os.path.exists(rep["work"]))
        self.assertFalse(os.path.exists(rep["step_outputs"]["licence-prep"]["cache-path"]))
        self.assertEqual(sorted(os.listdir(rep["runner_temp"])), ["flagparity-out"])
        self.assertEqual(sorted(os.listdir(os.path.join(rep["runner_temp"], "flagparity-out"))),
                         ["flagparity.sarif", "junit.xml", "scan-manifest.json", "verdicts.json"])

    def test_corrupt_or_foreign_cache_material_is_ignored(self):
        srv = H.server()
        for raw in (b"not json", b"{}", json.dumps({"schema": L.CACHE_SCHEMA}).encode()):
            args = H.scenario("row6")
            H.seed(args["cache_store"], args["licence_key"], None, raw=raw)
            rep = TA.run_local.run(WS, TA.action_python(), {}, **args)
            _RUNS.append(rep)
            self.assertEqual(rep["outputs"]["licence-state"], "FREE_INVALID", raw)
        # a "valid" record written for another key does not open paid features for this key
        args = H.scenario("row6")
        forged = H.record(H.key("someone-else"), "PAID_VERIFIED", "VALID", H.now(), H.now(), None)
        H.seed(args["cache_store"], args["licence_key"], forged)
        rep = TA.run_local.run(WS, TA.action_python(), {}, **args)
        _RUNS.append(rep)
        self.assertEqual(rep["outputs"]["licence-state"], "FREE_INVALID")
        self.assertGreater(srv.count(args["licence_key"]), 0)


# ---------------------------------------------------------------------------------------------- Action: 429 in parallel
class T5Parallel429(unittest.TestCase):
    """§2.3: N jobs on a cold cache at once against a 3 req/s limit (429 + Retry-After: 1 above it). None fails,
    each makes at most 3 requests and spends at most the 30 s budget on them, the first save wins and the others
    only warn, and a later run is served from the cache."""

    N = 8

    def test_parallel(self):
        srv = H.server()
        k = H.key("parallel")
        srv.behaviours[k] = ("rate", 3, H.FAR_EXPIRY)
        store = H.new_store()
        reps, errs = [None] * self.N, []

        def one(i):
            try:
                t = time.monotonic()
                reps[i] = (TA.run_local.run(WS, TA.action_python(), {}, licence_key=k, action_dir=H.action_copy(),
                                            cache_store=store), time.monotonic() - t)
            except Exception as e:  # noqa: BLE001
                errs.append(e)
        threads = [threading.Thread(target=one, args=(i,)) for i in range(self.N)]
        t0 = time.monotonic()
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        wall = time.monotonic() - t0
        self.assertEqual(errs, [])
        states = [r["outputs"]["licence-state"] for r, _ in reps]
        _RUNS.extend(r for r, _ in reps)
        # a job that starts after the first save restores it (PAID_CACHED); none falls to the free tier
        self.assertTrue(set(states) <= {"PAID_VERIFIED", "PAID_UNVERIFIED", "PAID_CACHED"}, states)
        self.assertTrue(all(r["exit_code"] == 0 for r, _ in reps))
        statuses = srv.statuses(k)
        self.assertLessEqual(len(statuses), 3 * self.N)
        self.assertGreater(statuses.count(429), 0)  # the limit really bit
        saves = [e for r, _ in reps for e in r["cache_events"] if e["op"] == "save"]
        self.assertEqual(sum(1 for e in saves if e["saved"]), 1)
        self.assertEqual(len(saves), states.count("PAID_VERIFIED"))
        self.assertLess(max(s for _, s in reps), 30.0 + 15.0)  # 30 s budget + the run's own work
        n_before = len(statuses)
        later = TA.run_local.run(WS, TA.action_python(), {}, licence_key=k, action_dir=H.action_copy(), cache_store=store)
        _RUNS.append(later)
        self.assertEqual(later["outputs"]["licence-state"], "PAID_CACHED")
        self.assertEqual(len(srv.statuses(k)), n_before)
        T5Parallel429.measured = {"jobs": self.N, "states": {s: states.count(s) for s in set(states)},
                                  "requests": len(statuses), "http_429": statuses.count(429),
                                  "http_200": statuses.count(200), "saves_won": 1,
                                  "save_warnings": sum(1 for e in saves if not e["saved"]),
                                  "max_run_s": round(max(s for _, s in reps), 1), "wall_s": round(wall, 1)}


# ---------------------------------------------------------------------------------------------- the J-1 hook
class T5HookRemoved(unittest.TestCase):
    """End condition 2: the J-1 hook is gone from action/ and setting it changes nothing."""

    def test_no_hook_string_in_action(self):
        hits = []
        for d, dirs, files in os.walk(ACTION):
            dirs[:] = [x for x in dirs if x != "__pycache__"]
            for f in files:
                with open(os.path.join(d, f), "rb") as fh:
                    data = fh.read()
                if HOOK.encode() in data or ("TEST_" + "LICENCE").encode() in data:
                    hits.append(os.path.relpath(os.path.join(d, f), ACTION))
        self.assertEqual(hits, [])
        self.assertFalse(os.path.exists(os.path.join(TA.TESTS, "fixtures", "licence")))

    def test_hook_variable_has_no_effect(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "licence.json")
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(LS.make("PAID_VERIFIED", "2027-11-27T00:00:00Z", "0a1b2c3d"), fh)
            rep = act({"files": "flags/flagd-0003.json"}, extra_env={HOOK: p, "FLAGPARITY_DEBUG": "1"})
        self.assertEqual(rep["outputs"]["licence-state"], "FREE_NO_KEY")

    def test_test_copy_differs_in_licence_config_only(self):
        self.assertEqual(H.copy_differences(H.action_copy()), [os.path.join("wrapper", "licence_config.py")])

    def test_key_reaches_only_the_licence_steps(self):
        sys.path.insert(0, TA.VENDOR)
        import yaml
        with open(os.path.join(ACTION, "action.yml"), encoding="utf-8") as fh:
            meta = yaml.safe_load(fh)
        with_key = [s["id"] for s in meta["runs"]["steps"]
                    if "inputs.licence-key" in json.dumps(s.get("env", {})) + json.dumps(s.get("with", {}))]
        self.assertEqual(with_key, ["licence-prep", "licence"])
        self.assertEqual([s["id"] for s in meta["runs"]["steps"]],
                         ["py", "init", "licence-prep", "cache-restore", "licence", "cache-save", "select", "detect",
                          "render", "cleanup"])


# ---------------------------------------------------------------------------------------------- key leaks (last)
class T5ZNoLeak(unittest.TestCase):
    """End condition 3: over every Action run of this module (every §2.5 row, the cache round trips, the
    whitespace keys, the parallel 429 runs), the key -- and the customer data of the 200 body -- is nowhere in the
    generated material: summary, annotations, stdout, stderr, step outputs, Action outputs, licence.json and the rest
    of the work directory, the cache directory, the cache store (what actions/cache would upload), RUNNER_TEMP
    (out-dir included), the Action copy; then every file under the temporary directory changed during this run."""

    def test_zz_no_key_anywhere(self):
        if os.path.isdir(os.path.join(TA.STAGE, "flagparity")):
            self.assertGreater(len(_RUNS), 20)
        else:
            # the copy of the Action alone: the classes that need publish/stage were skipped, and their runs with
            # them; the check still covers every run that took place
            self.assertGreater(len(_RUNS), 0)
        needles = [H.SENTINEL.encode(), H.EMAIL.encode(), b"Customer Name"]
        hits, scanned = [], 0

        def check(where, data):
            nonlocal scanned
            scanned += 1
            for n in needles:
                if n in data:
                    hits.append((where, n[:12]))

        roots = set()
        for rep in _RUNS:
            visible = {k: rep.get(k) for k in ("summary", "annotations", "stdout", "steps", "outputs", "step_outputs",
                                               "cache_events", "notes")}
            check("report", json.dumps(visible, ensure_ascii=False).encode("utf-8"))
            for k in ("work_snapshot", "cache_dir_snapshot", "cache_store", "runner_temp", "action_dir"):
                if rep.get(k):
                    roots.add(rep[k])
        for root in roots:
            for d, dirs, files in os.walk(root):
                if os.path.realpath(root) == os.path.realpath(ACTION):
                    dirs[:] = [x for x in dirs if x != "tests"]  # the test sources hold the fake customer data
                for f in files:
                    p = os.path.join(d, f)
                    if os.path.isfile(p) and not os.path.islink(p):
                        with open(p, "rb") as fh:
                            check(p, fh.read())
        for d, _, files in os.walk(tempfile.gettempdir()):
            for f in files:
                p = os.path.join(d, f)
                try:
                    if os.path.islink(p) or not os.path.isfile(p) or os.path.getmtime(p) < _START - 1 \
                            or os.path.getsize(p) > 64 << 20:
                        continue
                    with open(p, "rb") as fh:
                        check(p, fh.read())
                except OSError:
                    continue
        self.assertEqual(hits, [])
        self.assertGreater(scanned, 100)
        # what licence.json and the cache record may hold (§2.7): no field beyond these
        for rep in _RUNS:
            lj = os.path.join(rep["work_snapshot"] or "", "licence.json")
            if os.path.isfile(lj):
                with open(lj, encoding="utf-8") as fh:
                    self.assertEqual(set(json.load(fh)), set(LS.FIELDS))
            for e in rep["cache_events"]:  # the records this Action saved (not the test's own corrupt material)
                if e["op"] == "save" and e["saved"]:
                    with open(os.path.join(rep["cache_store"], e["key"], "data", L.RECORD_NAME), encoding="utf-8") as fh:
                        self.assertEqual(set(json.load(fh)), set(L._RECORD_FIELDS))
                    self.assertEqual(os.listdir(os.path.join(rep["cache_store"], e["key"], "data")), [L.RECORD_NAME])
        out = os.environ.get("FLAGPARITY_TEST_T5_MEASURED")
        if out:
            with open(out, "w", encoding="utf-8") as fh:
                json.dump({"rows": MEASURED, "parallel": getattr(T5Parallel429, "measured", None),
                           "runs_scanned": len(_RUNS), "files_scanned": scanned}, fh, indent=1)


if __name__ == "__main__":
    unittest.main()
