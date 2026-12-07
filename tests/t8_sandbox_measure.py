"""T-8 (early technical checks): measure Polar's real validate endpoint in the SANDBOX. Not a unit test; it makes
real HTTPS requests to https://sandbox-api.polar.sh and never to production. Re-runnable:

  FLAGPARITY_TEST_PYTHON=$(command -v python3.12) python3 action/tests/t8_sandbox_measure.py \
      --fixtures ~/.flagparity-t8/sandbox.json --out t8-sandbox.json [--skip-rate]

The fixtures file lives OUTSIDE the repository and is never copied into it. It holds the owner's sandbox objects:

  {"org_a": "<uuid>", "benefit_a1": "<uuid>", "key_a1": "<licence key issued under org_a / benefit_a1>",
   "benefit_a2": "<uuid>", "key_a2": "<licence key issued under org_a / benefit_a2>",
   "org_b": "<uuid>", "benefit_b": "<uuid>", "key_b": "<licence key issued under org_b / benefit_b>"}

Cases (the request always carries org_a / benefit_a1, as the Action would with these identifiers built in):
  a  key_a1                    valid key for the organisation + benefit
  b  key_b                     key issued under a different organisation
  c  key_a2                    key issued under the same organisation, different benefit
  d  a random unknown key
Controls (show that the b / c keys are good keys in their own scope, so a 404 in b / c is the scope, not the key):
  b-own  key_b  with org_b / benefit_b
  c-own  key_a2 with org_a / benefit_a2
Plus: a 422 probe (malformed organization_id, raw only), U-2 (validations / last_validated_at before and after),
and U-1 (rate-limit unit, below).
--u12 (run after the owner revokes key_a2 in the sandbox dashboard): U-12, key_a2 in its own scope (raw, adapter,
whole Action) and in case c's scope (raw), with key_a1 as a control.

For every case it records: the raw response (HTTP status, chosen headers, body SHAPE), what the shipped adapter
classifies it as (run in a subprocess from a copy of action/ whose wrapper/licence_config.py points at the
sandbox, the existing test-copy mechanism), the state the whole Action reaches on that copy (run_local), and what
ModelPolar (test_t5) returns today for the same request. Keys are never written out: only a 12-hex-digit hash
(sha256 over provider, organisation and key, as the Action's cache key) and the text before the first "-". Every
key value in a response body is replaced by <KEY:label> before anything is kept, and the output is checked to
contain no key before it is written.

U-1 (BUSINESS-PHASE1-DESIGN.md §2.3, §9): what the documented 3 requests/second of the unauthenticated validate
is counted per. From one IP:
  r1  burst of 8 concurrent requests, same key, org_a            -> 429s?  (the limit exists here)
  r2  burst of 8 concurrent requests, 8 different unknown keys     -> 429s?  if yes: not per key
  r3  3 to org_a and 3 to org_b at once (6 in total)               -> 429s?  if yes: shared across organisations
  r4  3 per second for 4 seconds, paced                            -> 429s?  (no 429 expected at the stated rate)
Each burst waits for the previous window to pass first (Retry-After, at least 3 s). One IP cannot tell "per IP"
from "global"; nor "per organisation" from "per (organisation, IP)" -- the report says which remain open.
"""
import argparse
import datetime as _dt
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
import licence_harness as H  # noqa: E402
import run_local  # noqa: E402
from wrapper import polar  # noqa: E402

HOST = "sandbox-api.polar.sh"
assert polar.SANDBOX == "https://" + HOST
WORKSPACE = os.path.join(TESTS, "fixtures", "workspace")
HEADER_VALUES = re.compile(r"(ratelimit|rate-limit|retry-after|content-type|^server$|^date$|^via$|^cf-cache-status$)",
                           re.I)
FIELDS = ("organization_id", "benefit_id", "key", "org_a", "benefit_a1", "key_a1", "benefit_a2", "key_a2", "org_b",
          "benefit_b", "key_b")


# ---------------------------------------------------------------------------------------------- redaction
class Redactor(object):
    def __init__(self, fx):
        self.keys = {}  # key value -> label

    def add(self, value, label):
        self.keys[value] = label

    def text(self, s):
        for v, label in sorted(self.keys.items(), key=lambda kv: -len(kv[0])):
            s = s.replace(v, "<KEY:%s>" % label)
        return s

    def check(self, s):
        for v in self.keys:
            if v in s:
                raise SystemExit("refusing to write output: a key value would be written")


def key_ref(provider_org, key):
    """How a key is named in the output: hash bound to the organisation it was issued under, and its prefix."""
    h = hashlib.sha256("\0".join(("polar", provider_org, key)).encode("utf-8")).hexdigest()[:12]
    prefix = key.split("-", 1)[0] if "-" in key else ""
    return {"sha256_12": h, "prefix": prefix if len(prefix) <= 16 else prefix[:4] + "...", "length": len(key)}


def shape(v):
    if isinstance(v, dict):
        return {k: shape(x) for k, x in v.items()}
    if isinstance(v, list):
        return [shape(v[0])] if v else []
    if v is None:
        return "null"
    return type(v).__name__


# ---------------------------------------------------------------------------------------------- raw request
def raw_post(body, timeout=15.0):
    """One POST to the sandbox validate endpoint, made the same way as the adapter (same path and headers)."""
    data = json.dumps(body, separators=(",", ":")).encode("utf-8")
    conn = http.client.HTTPSConnection(HOST, 443, timeout=timeout, context=ssl.create_default_context())
    t0 = time.monotonic()
    try:
        conn.request("POST", polar.PATH, body=data, headers={"Content-Type": "application/json",
                                                            "Accept": "application/json",
                                                            "User-Agent": polar.USER_AGENT})
        resp = conn.getresponse()
        raw = resp.read(polar.MAX_BODY_BYTES + 1)
        return {"status": resp.status, "headers": resp.getheaders(), "body": raw, "t0": t0,
                "elapsed_ms": round((time.monotonic() - t0) * 1000)}
    finally:
        conn.close()


def describe(resp, red, requested):
    """The kept part of a response: status, header names (values for a few), body shape, chosen values."""
    hdr_names = sorted({k.lower() for k, _ in resp["headers"]})
    hdr_values = {k.lower(): v for k, v in resp["headers"] if HEADER_VALUES.search(k)}
    text = red.text(resp["body"].decode("utf-8", "replace"))
    out = {"status": resp["status"], "elapsed_ms": resp["elapsed_ms"], "header_names": hdr_names,
           "header_values": hdr_values}
    try:
        doc = json.loads(text)
    except ValueError:
        out["body"] = {"json": False, "bytes": len(resp["body"]), "head": text[:200]}
        return out
    out["body_shape"] = shape(doc)
    if resp["status"] == 200 and isinstance(doc, dict):
        out["values"] = {
            "status": doc.get("status"),
            "organization_id_is_requested": doc.get("organization_id") == requested.get("organization_id"),
            "benefit_id_is_requested": doc.get("benefit_id") == requested.get("benefit_id"),
            "key_echoed": doc.get("key", "").startswith("<KEY:") if isinstance(doc.get("key"), str) else None,
            "display_key_form": re.sub(r"[A-Za-z0-9]", "x", doc["display_key"]) if isinstance(
                doc.get("display_key"), str) else doc.get("display_key"),
            "expires_at": doc.get("expires_at"), "validations": doc.get("validations"),
            "last_validated_at": doc.get("last_validated_at"), "usage": doc.get("usage"),
            "limit_usage": doc.get("limit_usage"), "limit_activations": doc.get("limit_activations"),
            "customer_fields": sorted(doc["customer"]) if isinstance(doc.get("customer"), dict) else None,
        }
    else:
        out["body"] = doc  # error bodies; any key in them is already <KEY:...>
    return out


# ---------------------------------------------------------------------------------------------- adapter + Action
def make_sandbox_copy(org, benefit):
    """The test-copy mechanism of licence_harness, pointed at polar.SANDBOX with the sandbox identifiers."""
    parent = tempfile.mkdtemp(prefix="fp-t8-copy-")
    dst = os.path.join(parent, "action")
    shutil.copytree(H.ACTION, dst, ignore=shutil.ignore_patterns("__pycache__", "tests"))
    with open(os.path.join(dst, H.CONFIG_NAME), "w", encoding="utf-8") as fh:
        fh.write(H.TEST_CONFIG % (polar.SANDBOX, org, benefit))
    diffs = H.copy_differences(dst)
    assert diffs == [H.CONFIG_NAME], diffs
    return parent, dst


ADAPTER_PROBE = r'''
import json, sys
sys.path.insert(0, sys.argv[1])
from wrapper import licence_config, licence_verify as LV
req = json.loads(sys.stdin.read())
r = licence_config.adapter().validate(LV.Request(req["key"], licence_config.provider_ref(), 10.0))
print(json.dumps({"base_url": licence_config.BASE_URL, "outcome": r.outcome, "detail": r.detail,
                  "expires_at": getattr(r, "expires_at", None)}))
'''


def adapter_on_copy(copy, py, key):
    p = subprocess.run([py, "-E", "-s", "-c", ADAPTER_PROBE, copy], input=json.dumps({"key": key}),
                       capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        return {"error": p.stderr[-500:]}
    return json.loads(p.stdout)


def action_on_copy(copy, py, key):
    t0 = time.monotonic()
    rep = run_local.run(WORKSPACE, py, inputs={"files": "flags/flagd-0003.json\nflags/flipt-0077.yaml"},
                        action_dir=copy, licence_key=key)
    return {"licence-state": rep["outputs"].get("licence-state"), "exit_code": rep["exit_code"],
            "detected-count": rep["outputs"].get("detected-count"), "gate": rep["outputs"].get("gate"),
            "verdict_written": bool(rep["outputs"].get("verdict-path")),
            "warnings": [a["message"] for a in rep["annotations"] if a["level"] in ("warning", "error")],
            "wall_s": round(time.monotonic() - t0, 2)}


def modelled(issued, body):
    """What ModelPolar (test_t5) returns today for this request body."""
    import test_t5
    m = test_t5.ModelPolar(polar.SANDBOX, issued)
    status, _h, raw = m._exchange(None, json.dumps(body).encode("utf-8"), 10.0)
    doc = json.loads(raw.decode("utf-8"))
    out = {"status": status, "body_shape": shape(doc)}
    if status != 200:
        out["body"] = doc
    else:
        out["values"] = {"status": doc["status"], "benefit_id_is_requested": doc["benefit_id"] == body["benefit_id"],
                         "expires_at": doc["expires_at"], "customer_fields": sorted(doc["customer"])}
    out["classified"] = test_t5.ModelPolar._classify((status, {}, raw), body["benefit_id"]).outcome
    return out


# ---------------------------------------------------------------------------------------------- U-1
def burst(bodies, red):
    """All bodies sent at once (a barrier releases the threads together)."""
    barrier, results = threading.Barrier(len(bodies)), [None] * len(bodies)

    def one(i, b):
        barrier.wait()
        try:
            results[i] = raw_post(b)
        except Exception as e:  # noqa: BLE001
            results[i] = {"error": type(e).__name__}

    ts = [threading.Thread(target=one, args=(i, b)) for i, b in enumerate(bodies)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    t_min = min(r["t0"] for r in results if "t0" in r)
    return [{"status": r.get("status"), "error": r.get("error"),
             "sent_ms": round((r["t0"] - t_min) * 1000) if "t0" in r else None,
             "elapsed_ms": r.get("elapsed_ms"),
             "rate_headers": {k.lower(): v for k, v in r.get("headers", []) if HEADER_VALUES.search(k)
                              and k.lower() not in ("date", "content-type", "server")}} for r in results]


def settle(prev):
    ra = [float(r["rate_headers"].get("retry-after", 0) or 0) for r in prev or []]
    time.sleep(max([3.0] + [x + 1.0 for x in ra]))


def rate_unit(fx, red):
    A = {"organization_id": fx["org_a"], "benefit_id": fx["benefit_a1"]}
    B = {"organization_id": fx["org_b"], "benefit_id": fx["benefit_b"]}
    key_a, key_b = fx["key_a1"], fx["key_b"]
    out = {}
    time.sleep(3.0)
    out["r1_same_key_8"] = burst([dict(A, key=key_a)] * 8, red)
    settle(out["r1_same_key_8"])
    unknown = ["fp-t8-unknown-" + secrets.token_hex(12) for _ in range(8)]
    for i, u in enumerate(unknown):
        red.add(u, "unknown-r2-%d" % i)
    out["r2_distinct_unknown_keys_8"] = burst([dict(A, key=u) for u in unknown], red)
    settle(out["r2_distinct_unknown_keys_8"])
    out["r3_org_a_3_plus_org_b_3"] = burst([dict(A, key=key_a)] * 3 + [dict(B, key=key_b)] * 3, red)
    for i, r in enumerate(out["r3_org_a_3_plus_org_b_3"]):
        r["org"] = "a" if i < 3 else "b"
    settle(out["r3_org_a_3_plus_org_b_3"])
    paced = []
    t0 = time.monotonic()
    for i in range(12):  # 3 per second for 4 seconds
        target = t0 + i / 3.0
        time.sleep(max(0.0, target - time.monotonic()))
        r = raw_post(dict(A, key=key_a))
        paced.append({"status": r["status"], "sent_ms": round((r["t0"] - t0) * 1000),
                      "rate_headers": {k.lower(): v for k, v in r["headers"] if HEADER_VALUES.search(k)
                                       and k.lower() not in ("date", "content-type", "server")}})
    out["r4_paced_3_per_s_4s"] = paced
    out["summary"] = {k: sum(1 for r in v if r.get("status") == 429) for k, v in out.items()}
    return out


# ---------------------------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixtures", default=os.path.expanduser("~/.flagparity-t8/sandbox.json"))
    ap.add_argument("--out", required=True)
    ap.add_argument("--skip-rate", action="store_true")
    ap.add_argument("--no-fixtures", action="store_true",
                    help="no owner sandbox objects: case d and U-1 only, against two made-up organisation ids")
    ap.add_argument("--followup-only", action="store_true", help="U-1 follow-ups only (r5, or r6 with --two-ip-at)")
    ap.add_argument("--two-ip-at", help="r6: Unix time at which to send the local burst of 3")
    ap.add_argument("--u12", action="store_true",
                    help="U-12 only, after the owner revoked key_a2: key_a2 in its own scope and in case c's scope")
    a = ap.parse_args()
    if a.u12:
        return main_u12(a)
    if a.followup_only:
        return main_followup(a)
    if a.no_fixtures:
        return main_no_fixtures(a)
    if os.path.abspath(a.fixtures).startswith(os.path.dirname(H.ACTION) + os.sep):
        raise SystemExit("the fixtures file must live outside the repository")
    with open(a.fixtures, encoding="utf-8") as fh:
        fx = json.load(fh)
    missing = [k for k in FIELDS[3:] if not fx.get(k)]
    if missing:
        raise SystemExit("fixtures missing: %s" % ", ".join(missing))
    py = os.environ.get("FLAGPARITY_TEST_PYTHON") or sys.executable
    red = Redactor(fx)
    for label in ("key_a1", "key_a2", "key_b"):
        red.add(fx[label], label)
    unknown = "fp-t8-unknown-" + secrets.token_hex(16)
    red.add(unknown, "unknown")
    issued = {fx["key_a1"]: (fx["org_a"], fx["benefit_a1"]), fx["key_a2"]: (fx["org_a"], fx["benefit_a2"]),
              fx["key_b"]: (fx["org_b"], fx["benefit_b"])}
    A = {"organization_id": fx["org_a"], "benefit_id": fx["benefit_a1"]}
    cases = [
        ("a", "valid key, same organisation + benefit", fx["key_a1"], A, True),
        ("b", "key of a different organisation", fx["key_b"], A, True),
        ("c", "same organisation, different benefit", fx["key_a2"], A, True),
        ("d", "unknown key", unknown, A, True),
        ("b-own", "control: key_b in its own scope", fx["key_b"],
         {"organization_id": fx["org_b"], "benefit_id": fx["benefit_b"]}, False),
        ("c-own", "control: key_a2 in its own scope", fx["key_a2"],
         {"organization_id": fx["org_a"], "benefit_id": fx["benefit_a2"]}, False),
    ]
    parent, copy = make_sandbox_copy(fx["org_a"], fx["benefit_a1"])
    result = {"measured_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "endpoint": polar.SANDBOX + polar.PATH, "python": py,
              "identifiers": {k: fx[k] for k in ("org_a", "benefit_a1", "benefit_a2", "org_b", "benefit_b")},
              "keys": {"key_a1": key_ref(fx["org_a"], fx["key_a1"]), "key_a2": key_ref(fx["org_a"], fx["key_a2"]),
                       "key_b": key_ref(fx["org_b"], fx["key_b"]), "unknown": {"form": "fp-t8-unknown-<32 hex>"}},
              "copy_differs_in": H.copy_differences(copy), "cases": {}}
    try:
        for cid, what, key, scope, full in cases:
            body = dict(scope, key=key)
            row = {"what": what, "request_scope": {"organization_id": scope["organization_id"],
                                                   "benefit_id": scope["benefit_id"]},
                   "measured": describe(raw_post(body), red, body), "modelled": modelled(issued, body)}
            if full:
                row["adapter_on_sandbox_copy"] = adapter_on_copy(copy, py, key)
                row["action_on_sandbox_copy"] = action_on_copy(copy, py, key)
            result["cases"][cid] = row
            time.sleep(1.0)
        # 422: malformed organization_id (the adapter never sends this; raw only, to measure the shape)
        result["probe_422"] = describe(raw_post({"key": unknown, "organization_id": "not-a-uuid",
                                                 "benefit_id": fx["benefit_a1"]}), red, {})
        time.sleep(1.0)
        # U-2: does a validate update validations / last_validated_at?
        u2 = []
        for _ in range(2):
            d = describe(raw_post(dict(A, key=fx["key_a1"])), red, dict(A, key=fx["key_a1"]))
            u2.append({k: d.get("values", {}).get(k) for k in ("validations", "last_validated_at", "usage")})
            time.sleep(2.0)
        result["u2_two_validates"] = u2
        if not a.skip_rate:
            result["u1_rate_unit"] = rate_unit(fx, red)
    finally:
        shutil.rmtree(parent, ignore_errors=True)
        run_local_cleanup()
    text = json.dumps(result, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    red.check(text)
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(a.out)


def raw_record(r, red):
    """A short record of one response (429 bodies and header names kept: is it Cloudflare's or Polar's?)."""
    out = {"status": r["status"], "elapsed_ms": r["elapsed_ms"],
           "header_names": sorted({k.lower() for k, _ in r["headers"]}),
           "retry-after": dict((k.lower(), v) for k, v in r["headers"]).get("retry-after")}
    if r["status"] != 404:
        out["body"] = red.text(r["body"].decode("utf-8", "replace"))[:300]
    return out


def retry_after_followup(fx, red):
    """r5: is Retry-After: 60 the real wait? A burst of 6, then one request each at +1.5 s, +5 s and +11 s (11 s is
    just past the adapter's 10 s cap on Retry-After)."""
    A = {"organization_id": fx["org_a"], "benefit_id": fx["benefit_a1"]}
    b = burst([dict(A, key=fx["key_a1"])] * 6, red)
    t_end = time.monotonic()
    singles = []
    for at in (1.5, 5.0, 11.0):
        time.sleep(max(0.0, t_end + at - time.monotonic()))
        r = raw_post(dict(A, key=fx["key_a1"]))
        singles.append(dict(raw_record(r, red), after_burst_s=at))
    # one 429 body / header set in full, for the record
    probe = None
    for _ in range(6):
        r = raw_post(dict(A, key=fx["key_a1"]))
        if r["status"] == 429:
            probe = raw_record(r, red)
            break
    return {"burst": b, "singles_after_burst": singles, "a_429_response": probe}


def two_ip_local(fx, red, at_epoch):
    """r6 (local half): 3 requests at once at wall-clock `at_epoch`; a GitHub runner sends 3 at the same second."""
    A = {"organization_id": fx["org_a"], "benefit_id": fx["benefit_a1"]}
    time.sleep(max(0.0, at_epoch - time.time()))
    t = time.time()
    res = burst([dict(A, key=fx["key_a1"])] * 3, red)
    return {"fired_at_epoch": round(t, 3), "results": res}


def main_no_fixtures(a):
    """Without the owner's sandbox objects (BUSINESS-EARLY-CHECKS-REPORT.md §1): organisation and benefit ids are
    random UUIDs that exist in no Polar organisation, and every key is a random unknown key. Measures case d (raw,
    adapter on the sandbox copy, whole Action on the copy, ModelPolar), the 422 probe and U-1. Cases a-c, the controls
    and U-2 need issued keys and are not run."""
    import uuid
    py = os.environ.get("FLAGPARITY_TEST_PYTHON") or sys.executable
    fx = {"org_a": str(uuid.uuid4()), "benefit_a1": str(uuid.uuid4()),
          "org_b": str(uuid.uuid4()), "benefit_b": str(uuid.uuid4()),
          "key_a1": "fp-t8-unknown-" + secrets.token_hex(16), "key_b": "fp-t8-unknown-" + secrets.token_hex(16)}
    red = Redactor(fx)
    red.add(fx["key_a1"], "unknown-a")
    red.add(fx["key_b"], "unknown-b")
    A = {"organization_id": fx["org_a"], "benefit_id": fx["benefit_a1"]}
    parent, copy = make_sandbox_copy(fx["org_a"], fx["benefit_a1"])
    result = {"mode": "no-fixtures", "measured_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "endpoint": polar.SANDBOX + polar.PATH, "python": py,
              "identifiers": {"org_a": fx["org_a"] + " (random, exists nowhere)",
                              "benefit_a1": fx["benefit_a1"] + " (random)",
                              "org_b": fx["org_b"] + " (random, exists nowhere)", "benefit_b": fx["benefit_b"] + " (random)"},
              "keys": {"unknown-a": {"form": "fp-t8-unknown-<32 hex>"}, "unknown-b": {"form": "fp-t8-unknown-<32 hex>"}},
              "copy_differs_in": H.copy_differences(copy), "cases": {}}
    try:
        body = dict(A, key=fx["key_a1"])
        result["cases"]["d"] = {"what": "unknown key (organisation and benefit ids made up)",
                                "request_scope": dict(A), "measured": describe(raw_post(body), red, body),
                                "modelled": modelled({}, body),
                                "adapter_on_sandbox_copy": adapter_on_copy(copy, py, fx["key_a1"]),
                                "action_on_sandbox_copy": action_on_copy(copy, py, fx["key_a1"])}
        time.sleep(1.0)
        result["probe_422"] = describe(raw_post({"key": fx["key_a1"], "organization_id": "not-a-uuid",
                                                 "benefit_id": fx["benefit_a1"]}), red, {})
        if not a.skip_rate:
            result["u1_rate_unit"] = rate_unit(fx, red)
            time.sleep(61.0)
            result["u1_retry_after"] = retry_after_followup(fx, red)
    finally:
        shutil.rmtree(parent, ignore_errors=True)
        run_local_cleanup()
    text = json.dumps(result, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    red.check(text)
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(a.out)


def main_followup(a):
    """--followup-only: r5 (Retry-After) and, with --two-ip-at, r6 (local half), without re-running the rest."""
    import uuid
    fx = {"org_a": str(uuid.uuid4()), "benefit_a1": str(uuid.uuid4()),
          "key_a1": "fp-t8-unknown-" + secrets.token_hex(16)}
    red = Redactor(fx)
    red.add(fx["key_a1"], "unknown-a")
    result = {"mode": "followup", "measured_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    if a.two_ip_at:
        result["u1_two_ip_local"] = two_ip_local(fx, red, float(a.two_ip_at))
    else:
        result["u1_retry_after"] = retry_after_followup(fx, red)
    text = json.dumps(result, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    red.check(text)
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(a.out)


def main_u12(a):
    """--u12 (BUSINESS-PHASE1-DESIGN.md U-12): after the owner revoked key_a2 in the sandbox dashboard, does validate
    answer 200 with a status other than "granted", or 404? key_a2 is asked in its own scope (org_a / benefit_a2: raw,
    the adapter on a sandbox copy built for that scope, the whole Action on that copy, ModelPolar with key_a2 no longer
    issued) and in case c's scope (org_a / benefit_a1, raw). key_a1 (not revoked) is asked once as a control."""
    with open(a.fixtures, encoding="utf-8") as fh:
        fx = json.load(fh)
    missing = [k for k in FIELDS[3:] if not fx.get(k)]
    if missing:
        raise SystemExit("fixtures missing: %s" % ", ".join(missing))
    py = os.environ.get("FLAGPARITY_TEST_PYTHON") or sys.executable
    red = Redactor(fx)
    for label in ("key_a1", "key_a2", "key_b"):
        red.add(fx[label], label)
    own = {"organization_id": fx["org_a"], "benefit_id": fx["benefit_a2"]}
    A = {"organization_id": fx["org_a"], "benefit_id": fx["benefit_a1"]}
    parent, copy = make_sandbox_copy(fx["org_a"], fx["benefit_a2"])
    result = {"mode": "u12", "measured_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "endpoint": polar.SANDBOX + polar.PATH, "python": py,
              "identifiers": {k: fx[k] for k in ("org_a", "benefit_a1", "benefit_a2")},
              "keys": {"key_a1": key_ref(fx["org_a"], fx["key_a1"]), "key_a2": key_ref(fx["org_a"], fx["key_a2"])},
              "copy_scope": "org_a / benefit_a2", "copy_differs_in": H.copy_differences(copy), "cases": {}}
    try:
        body = dict(own, key=fx["key_a2"])
        result["cases"]["u12-own"] = {
            "what": "revoked key_a2 in its own scope", "request_scope": dict(own),
            "measured": describe(raw_post(body), red, body),
            "modelled_if_not_issued": modelled({fx["key_a1"]: (fx["org_a"], fx["benefit_a1"])}, body),
            "adapter_on_sandbox_copy": adapter_on_copy(copy, py, fx["key_a2"]),
            "action_on_sandbox_copy": action_on_copy(copy, py, fx["key_a2"])}
        time.sleep(1.0)
        body = dict(A, key=fx["key_a2"])
        result["cases"]["u12-c"] = {"what": "revoked key_a2 in case c's scope", "request_scope": dict(A),
                                    "measured": describe(raw_post(body), red, body)}
        time.sleep(1.0)
        body = dict(A, key=fx["key_a1"])
        result["cases"]["control-a1"] = {"what": "control: key_a1 (not revoked) in its own scope",
                                         "request_scope": dict(A), "measured": describe(raw_post(body), red, body)}
    finally:
        shutil.rmtree(parent, ignore_errors=True)
        run_local_cleanup()
    text = json.dumps(result, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    red.check(text)
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(a.out)


def run_local_cleanup():
    for d in run_local.TEMP_DIRS:
        shutil.rmtree(d, ignore_errors=True)
    del run_local.TEMP_DIRS[:]


if __name__ == "__main__":
    main()
