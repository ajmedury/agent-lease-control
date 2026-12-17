"""Stage 2 probe: call the mean tool and check each policy decision.

Arguments are COUNT=allow or COUNT=deny, for example `3=allow 4=deny`: send
that many values and expect that outcome. Exits non-zero on any mismatch, so
a rerun does not depend on someone reading the output.
"""
import json, os, sys
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

checks = []
for argument in sys.argv[1:]:
    count, _, expected = argument.partition("=")
    if not count.isdigit() or expected not in ("allow", "deny"):
        raise SystemExit(f"bad argument {argument!r}; use COUNT=allow or COUNT=deny")
    if not 1 <= int(count) <= 128:
        # Outside this range the evaluator returns an input error before it
        # reaches the policy, so the answer would be dogwood_error: not a
        # policy decision, and not what this probe checks.
        raise SystemExit(f"bad argument {argument!r}; COUNT must be from 1 to 128")
    checks.append((int(count), expected))
if not checks:
    raise SystemExit("nothing to check; pass arguments such as 3=allow 4=deny")

wrong = []
for n, expected in checks:
    values = list(range(1, n + 1))
    req = Request(os.environ["BROKER_URL"] + "/tools/mean", data=json.dumps({"values": values}).encode(), headers={"Content-Type": "application/json"})
    try:
        with urlopen(req, timeout=10) as r:
            status, raw = r.status, r.read()
    except HTTPError as e:
        status, raw = e.code, e.read()
    except (URLError, OSError) as e:
        # No answer at all says nothing about the policy either way.
        raise SystemExit(f"mean probe could not get an answer for {n} values: {e}")
    # Replacement characters are for the log line only. The body is parsed
    # from a strict UTF-8 decoding, so a malformed or differently encoded body
    # never yields accepted fields.
    print("RESULT", n, "values ->", status, raw.decode(errors="replace")[:300])
    try:
        body = json.loads(raw.decode("utf-8"))  # UTF-8 only; bytes would also accept UTF-16
    except (ValueError, RecursionError):  # RecursionError: nested too deeply to parse
        body = None
    if not isinstance(body, dict):
        body = {}
    if expected == "allow":
        # A number, not a bool: in Python True == 1.0.
        mean = body.get("mean")
        ok = (status == 200 and set(body) == {"mean"} and type(mean) in (int, float)
              and mean == sum(values) / n)
    else:
        # The middleware's own denial. A 403 for any other reason, such as the
        # middleware being down, is not the policy decision under test.
        ok = (status == 403 and body.get("error") == "middleware_denied"
              and body.get("reason_code") == "dogwood_deny")
    if not ok:
        wrong.append(f"{n} values: expected {expected}")
if wrong:
    raise SystemExit("mean probe failed: " + "; ".join(wrong))
print("mean probe passed")
