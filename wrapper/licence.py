"""Step ① licence: key normalisation, the licence cache record, retries and the state machine
(BUSINESS-PHASE1-DESIGN.md §2.3-§2.7; T-5).

The clock is given from outside (`Clock`: now / monotonic / sleep), and so is the randomness of the jitter, so that
every row of §2.5 and every retry path can be run in a test without waiting. The Action uses SystemClock.

Key (§2.7, J-51): leading and trailing whitespace (spaces, tabs, CR, LF and the other characters str.strip()
removes) is removed first; the stripped key is what is sent, hashed and cached under. It is never written,
printed or put into an exception message. Only these leave this module: the sha256 of provider/organisation/key
(cache key, cache record, the first 8 hex digits in licence.json), the state, the expiry time and fixed codes.

Cache record (flagparity.licence-cache/v1, §2.4), one JSON file carried by actions/cache:
  {"schema", "key_hash" (64 hex), "provider", "state", "outcome" (VALID | INVALID: the MoR's last definitive
   answer), "checked_at", "last_valid_at" | null, "expires_at" | null}

§2.5, evaluated top to bottom (`now` is read once, before any request):
  1 no key                                                   FREE_NO_KEY                       no request
  2 VALID record, last_valid_at < 24 h ago, not expired      PAID_CACHED                       no request
  3 INVALID record, checked_at < 24 h ago                    its FREE_INVALID / FREE_EXPIRED   no request
                                                             (a grace record is re-evaluated: grace or FREE_EXPIRED)
  -- otherwise one verification (up to 3 attempts, 30 s in all) --
  4 VALID, expires_at null or in the future                  PAID_VERIFIED                     record saved
  5 VALID with expires_at <= now, or INVALID with the        PAID_EXPIRY_GRACE until expires_at + 14 d,
    record's expires_at <= now                               then FREE_EXPIRED                 record saved
  6 INVALID otherwise                                        FREE_INVALID                      record saved
  7 TRANSIENT / MISCONFIGURED, record expires_at + 14 d <= now   FREE_EXPIRED                  not saved
  8 TRANSIENT / MISCONFIGURED, expires_at <= now < +14 d         PAID_EXPIRY_GRACE             not saved
  9 TRANSIENT / MISCONFIGURED otherwise                          PAID_UNVERIFIED (fail-open)   not saved
"""
import datetime as _dt
import hashlib
import json
import os
import random
import re
import time

from . import licence_state as LS
from . import licence_verify as LV

CACHE_SCHEMA = "flagparity.licence-cache/v1"
CACHE_PREFIX = "flagparity-lic-v1-"
CACHE_DIRNAME = "flagparity-licence-cache"   # under $RUNNER_TEMP: a stable path (the cache version hashes it)
RECORD_NAME = "record.json"
FRESH = _dt.timedelta(hours=24)              # §2.4: positive and negative results, R-3
GRACE = _dt.timedelta(days=LS.GRACE_DAYS)
NOTICE = _dt.timedelta(days=LS.NOTICE_DAYS)

_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_RECORD_FIELDS = ("schema", "key_hash", "provider", "state", "outcome", "checked_at", "last_valid_at", "expires_at")
_RECORD_STATES = {LV.VALID: ("PAID_VERIFIED", "PAID_EXPIRY_GRACE", "FREE_EXPIRED"),
                  LV.INVALID: ("FREE_INVALID", "FREE_EXPIRED", "PAID_EXPIRY_GRACE")}


# ---------------------------------------------------------------------------------------------- clock, time
class SystemClock(object):
    def now(self):
        return _dt.datetime.now(_dt.timezone.utc)

    def monotonic(self):
        return time.monotonic()

    def sleep(self, seconds):
        time.sleep(seconds)


def fmt(t):
    return t.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse(s):
    if not isinstance(s, str) or not _TIME.match(s):
        return None
    try:
        return _dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_dt.timezone.utc)
    except ValueError:
        return None


def _floor(t):
    return t.astimezone(_dt.timezone.utc).replace(microsecond=0)


# ---------------------------------------------------------------------------------------------- key, cache key
def normalise_key(raw):
    """J-51: strip leading/trailing whitespace and line breaks. '' means no key (§2.5 row 1)."""
    return raw.strip() if isinstance(raw, str) else ""


def key_hash(provider, organization_id, key):
    """§2.4 sha256(provider ‖ organization_id ‖ key), with NUL separators (J-57). 64 lowercase hex digits."""
    data = "\0".join((provider or "", organization_id or "", key)).encode("utf-8", "surrogateescape")
    return hashlib.sha256(data).hexdigest()


def cache_keys(khash, now):
    """(primary key, restore-keys prefix) of §2.4: flagparity-lic-v1-<first 32 hex>-<UTC date YYYYMMDD>."""
    prefix = "%s%s-" % (CACHE_PREFIX, khash[:32])
    return prefix + now.astimezone(_dt.timezone.utc).strftime("%Y%m%d"), prefix


# ---------------------------------------------------------------------------------------------- cache record
def validate_record(doc, khash, provider):
    """The record if it is well formed and belongs to this key and provider, else None (ignored, as if absent)."""
    if not isinstance(doc, dict) or set(doc) != set(_RECORD_FIELDS) or doc.get("schema") != CACHE_SCHEMA:
        return None
    if doc.get("key_hash") != khash or not _HEX64.match(khash) or doc.get("provider") != provider:
        return None
    if doc.get("outcome") not in _RECORD_STATES or doc.get("state") not in _RECORD_STATES[doc["outcome"]]:
        return None
    if parse(doc.get("checked_at")) is None:
        return None
    for f in ("last_valid_at", "expires_at"):
        if doc.get(f) is not None and parse(doc[f]) is None:
            return None
    if doc["outcome"] == LV.VALID and doc["last_valid_at"] is None:
        return None
    if doc["state"] in ("FREE_EXPIRED", "PAID_EXPIRY_GRACE") and doc["expires_at"] is None:
        return None
    return dict(doc)


def read_record(cache_dir, khash, provider):
    path = os.path.join(cache_dir, RECORD_NAME)
    try:
        with open(path, encoding="utf-8") as fh:
            return validate_record(json.load(fh), khash, provider)
    except (OSError, ValueError, RecursionError):
        return None


def write_record(cache_dir, record):
    os.makedirs(cache_dir, exist_ok=True)
    tmp = os.path.join(cache_dir, RECORD_NAME + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=1, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, os.path.join(cache_dir, RECORD_NAME))


def _record(khash, provider, state, outcome, now, last_valid_at, expires_at):
    return {"schema": CACHE_SCHEMA, "key_hash": khash, "provider": provider, "state": state, "outcome": outcome,
            "checked_at": fmt(now), "last_valid_at": last_valid_at, "expires_at": expires_at}


# ---------------------------------------------------------------------------------------------- retries
def verify_with_retries(call, clock, rng=None):
    """§2.3 / R-3 / J-47: at most MAX_ATTEMPTS requests and TOTAL_BUDGET_S seconds in all; each request gets
    min(PER_REQUEST_TIMEOUT_S, time left) as its own bound. Only TRANSIENT is retried (J-60). Waits: 429 with
    Retry-After -> min(Retry-After, 10 s) + U(0, 2 s); every other TRANSIENT (and 429 without Retry-After) ->
    1 s, 2 s (BACKOFF_S; the third value is never reached with 3 attempts). A wait that would not leave time for
    another request ends the loop. J-78: a 429 whose Retry-After is longer than the time left in the budget ends the
    loop at once (no wait, no further request): Polar's 429 locks the IP out for about 60 s (measured, BZ-12), so
    a retry inside the budget could only get 429 again. Returns (Result, [(detail, timeout_s), ...])."""
    rng = rng or random.SystemRandom()
    deadline = clock.monotonic() + LV.TOTAL_BUDGET_S
    attempts, res = [], None
    for i in range(LV.MAX_ATTEMPTS):
        left = deadline - clock.monotonic()
        if left <= 0:
            break
        timeout = min(LV.PER_REQUEST_TIMEOUT_S, left)
        res = call(timeout)
        attempts.append((res.detail, timeout))
        if res.outcome != LV.TRANSIENT or i == LV.MAX_ATTEMPTS - 1:
            break
        if res.detail == "http_429" and res.retry_after_s is not None:
            if float(res.retry_after_s) > deadline - clock.monotonic():
                break  # J-78
            wait = min(float(res.retry_after_s), LV.RETRY_AFTER_CAP_S) + rng.uniform(*LV.RETRY_JITTER_S)
        else:
            wait = LV.BACKOFF_S[i]
        if wait >= deadline - clock.monotonic():
            break
        clock.sleep(wait)
    if res is None:
        res = LV.Result(LV.TRANSIENT, "unknown", "budget")
    return res, attempts


# ---------------------------------------------------------------------------------------------- state machine
class Decision(object):
    __slots__ = ("doc", "record", "row", "attempts")

    def __init__(self, doc, record, row, attempts):
        self.doc = doc            # flagparity.licence-state/v1
        self.record = record      # flagparity.licence-cache/v1 to save, or None
        self.row = row            # §2.5 row number (for tests and the record of this build)
        self.attempts = attempts  # [(detail, timeout_s)]: no key material

    def __repr__(self):
        return "Decision(row=%r, state=%r)" % (self.row, self.doc["state"])


def _fresh(t, now):
    return t is not None and _dt.timedelta(0) <= now - t < FRESH


def _grace_or_expired(exp, now):
    return "PAID_EXPIRY_GRACE" if now < exp + GRACE else "FREE_EXPIRED"


def _notice_days(state, exp, now):
    if state in LS.PAID_STATES and state != "PAID_EXPIRY_GRACE" and exp is not None and now < exp <= now + NOTICE:
        return int((exp - now).total_seconds() // 86400)
    return None


def decide(key, record, verify, clock, rng=None, provider="unknown", organization_id=None):
    """key: the normalised key ('' = none). record: a validated cache record or None. verify(timeout_s) -> Result
    (one request). Returns a Decision. Never raises for any Result."""
    now = _floor(clock.now())
    if not key:
        return Decision(LS.free_no_key(), None, 1, [])
    khash = key_hash(provider, organization_id, key)
    kh8 = khash[:8]
    rec = record if record is not None and record.get("key_hash") == khash else None
    rexp_s = rec["expires_at"] if rec else None
    rexp = parse(rexp_s)

    def done(state, row, exp_s, new_record=None, attempts=(), cause=None):
        exp = parse(exp_s)
        shown = None if state == "FREE_INVALID" else exp_s
        doc = LS.make(state, shown, kh8, _notice_days(state, exp, now), cause)
        return Decision(doc, new_record, row, list(attempts))

    # rows 2 and 3: the cache answers, no request
    if rec and rec["outcome"] == LV.VALID and _fresh(parse(rec["last_valid_at"]), now) and \
            (rexp is None or now < rexp):
        return done("PAID_CACHED", 2, rexp_s)
    if rec and rec["outcome"] == LV.INVALID and _fresh(parse(rec["checked_at"]), now):
        if rec["state"] == "PAID_EXPIRY_GRACE":
            return done(_grace_or_expired(rexp, now), 3, rexp_s)
        return done(rec["state"], 3, rexp_s)

    res, attempts = verify_with_retries(verify, clock, rng)
    last_valid = rec["last_valid_at"] if rec else None
    if res.outcome == LV.VALID:
        exp = parse(res.expires_at)
        if exp is None or now < exp:
            state, row = "PAID_VERIFIED", 4
        else:
            state, row = _grace_or_expired(exp, now), 5
        return done(state, row, res.expires_at,
                    _record(khash, provider, state, LV.VALID, now, fmt(now), res.expires_at), attempts)
    if res.outcome == LV.INVALID:
        if rexp is not None and rexp <= now:
            state, row = _grace_or_expired(rexp, now), 5
        else:
            state, row = "FREE_INVALID", 6
        return done(state, row, rexp_s, _record(khash, provider, state, LV.INVALID, now, last_valid, rexp_s), attempts)
    cause = "action_side" if res.outcome == LV.MISCONFIGURED else "no_answer"
    if rexp is not None and rexp + GRACE <= now:
        return done("FREE_EXPIRED", 7, rexp_s, None, attempts, cause)
    if rexp is not None and rexp <= now:
        return done("PAID_EXPIRY_GRACE", 8, rexp_s, None, attempts, cause)
    return done("PAID_UNVERIFIED", 9, rexp_s, None, attempts, cause)


# ---------------------------------------------------------------------------------------------- the Action step
def prepare(raw_key, runner_temp, clock, provider, organization_id):
    """licence-prep step: the cache key, the restore prefix and the (emptied) cache directory. All '' without a key
    (the cache steps are then skipped)."""
    key = normalise_key(raw_key)
    if not key:
        return {"cache-key": "", "cache-restore-prefix": "", "cache-path": ""}
    primary, prefix = cache_keys(key_hash(provider, organization_id, key), _floor(clock.now()))
    cache_dir = os.path.join(runner_temp, CACHE_DIRNAME)
    _empty_dir(cache_dir)
    return {"cache-key": primary, "cache-restore-prefix": prefix, "cache-path": cache_dir}


def _empty_dir(d):
    import shutil
    if os.path.islink(d) or os.path.isfile(d):
        os.remove(d)
    elif os.path.isdir(d):
        shutil.rmtree(d)
    os.makedirs(d)


def run(raw_key, cache_dir, cache_hit, adapter, provider_ref, clock=None, rng=None):
    """licence step. Returns (licence-state document, save: bool). Writes the new record into cache_dir when there
    is one to save and the restore was not an exact hit of today's key (cache entries are immutable)."""
    clock = clock or SystemClock()
    provider = getattr(adapter, "provider", "unknown")
    org = provider_ref.get("organization_id")
    key = normalise_key(raw_key)
    if not key:
        return LS.free_no_key(), False
    khash = key_hash(provider, org, key)
    record = read_record(cache_dir, khash, provider) if cache_dir else None

    def verify(timeout_s):
        return LV.validate(LV.Request(key, provider_ref, timeout_s), adapter)

    d = decide(key, record, verify, clock, rng, provider, org)
    save = d.record is not None and bool(cache_dir) and cache_hit != "true"
    if save:
        write_record(cache_dir, d.record)
    return d.doc, save
