"""J-78 (DECISIONS.md BZ-13): a 429 whose Retry-After is longer than the time left in the 30 s budget ends the
verification at once: no wait, no further request. Polar's 429 locks the IP out for about 60 s (measured in the
sandbox, BZ-12 / BUSINESS-EARLY-CHECKS-REPORT.md §1.4), so a retry inside the budget could only get 429 again;
before J-78 the run spent about 23 s on that and still ended PAID_UNVERIFIED. The state is unchanged (§2.5 row 9,
fail-open; J-79 keeps it); only the waiting goes.

  FLAGPARITY_TEST_PYTHON=/path/to/python3.12  python3 -m unittest discover -s action/tests -v
"""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import licence_harness as H  # noqa: E402
import test_action as TA  # noqa: E402
from test_t5 import R, T5XX, VALID_FAR, FakeClock, FixedRng, Script, decide  # noqa: E402
from wrapper import licence as L  # noqa: E402
from wrapper import licence_verify as LV  # noqa: E402


def tearDownModule():
    TA.tearDownModule()


def r429(ra):
    return R(LV.TRANSIENT, "http_429", retry_after_s=ra)


def run_script(results, rng=None, cost=0.1):
    clock = FakeClock()
    script = Script(clock, results, cost)
    start = clock.monotonic()
    res, attempts = L.verify_with_retries(script, clock, rng or FixedRng(0.0))
    return res, script, clock, clock.monotonic() - start, attempts


class J78Unit(unittest.TestCase):
    def test_lockout_on_first_attempt_stops_at_once(self):
        """The measured case: Retry-After 60 on the first request -> one request, no wait, TRANSIENT http_429."""
        for ra in (60.0, 58.0, 30.0, 29.95):
            with self.subTest(retry_after=ra):
                res, s, c, spent, attempts = run_script([r429(ra), VALID_FAR], FixedRng(2.0))
                self.assertEqual((res.outcome, res.detail), (LV.TRANSIENT, "http_429"))
                self.assertEqual((len(s.timeouts), c.sleeps), (1, []))
                self.assertEqual([a[0] for a in attempts], ["http_429"])
                self.assertAlmostEqual(spent, 0.1)

    def test_retry_after_within_the_budget_is_still_followed(self):
        """Not longer than the time left (about 29.9 s after a 0.1 s request): the §2.3 wait as before, capped at 10 s."""
        for ra, want in ((29.85, 12.0), (20.0, 12.0), (10.0, 12.0), (3.0, 5.0), (0.0, 2.0)):
            with self.subTest(retry_after=ra):
                res, s, c, _, _ = run_script([r429(ra), VALID_FAR], FixedRng(2.0))
                self.assertEqual((res, c.sleeps), (VALID_FAR, [want]))

    def test_compared_with_the_time_left_at_that_attempt(self):
        """After 5xx (1 s back-off) the time left is 30 - 0.1 - 1 - 0.1 = 28.8: Retry-After 29 stops, 28 waits."""
        res, s, c, _, attempts = run_script([T5XX, r429(29.0), VALID_FAR], FixedRng(0.0))
        self.assertEqual(([a[0] for a in attempts], c.sleeps), (["http_5xx", "http_429"], [1.0]))
        self.assertEqual(res.detail, "http_429")
        res, s, c, _, attempts = run_script([T5XX, r429(28.0), VALID_FAR], FixedRng(0.0))
        self.assertEqual((res, c.sleeps), (VALID_FAR, [1.0, 10.0]))

    def test_429_without_retry_after_unchanged(self):
        res, s, c, _, _ = run_script([R(LV.TRANSIENT, "http_429"), VALID_FAR], FixedRng(2.0))
        self.assertEqual((res, c.sleeps), (VALID_FAR, [1.0]))

    def test_state_is_unchanged_paid_unverified(self):
        """§2.5 row 9 (fail-open, J-79 kept as is): no record -> PAID_UNVERIFIED, nothing saved, one attempt."""
        d, s, c = decide(None, [r429(60.0), VALID_FAR])
        self.assertEqual((d.doc["state"], d.row, d.record), ("PAID_UNVERIFIED", 9, None))
        self.assertEqual((len(s.timeouts), c.sleeps), (1, []))


class J78Action(unittest.TestCase):
    """The whole Action (run_local, the test copy) against the fake server's ("lockout", 60): Polar's measured 429
    (empty body, Retry-After counting down from 60)."""

    def test_lockout_run(self):
        srv = H.server()
        k = H.key("j78-lockout")
        srv.behaviours[k] = ("lockout", 60)
        t = time.monotonic()
        rep = TA.run_local.run(TA.WS, TA.action_python(), {"files": "\n".join(sorted(TA.FIVE)[:3])}, licence_key=k,
                               action_dir=H.action_copy(), cache_store=H.new_store())
        wall = time.monotonic() - t
        self.assertEqual(rep["outputs"]["licence-state"], "PAID_UNVERIFIED")
        self.assertEqual(srv.statuses(k), [429])          # one request; before J-78: three over about 23 s
        self.assertLess(wall, 15.0)                       # no 10 s + jitter waits
        self.assertEqual([e for e in rep["cache_events"] if e["op"] == "save"], [])
        self.assertTrue(any("could not verify the licence key" in a["message"] for a in rep["annotations"]))
        self.assertNotIn(k, repr(rep))


if __name__ == "__main__":
    unittest.main()
