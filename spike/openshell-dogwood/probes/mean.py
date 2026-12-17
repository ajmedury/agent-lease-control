"""Stage 2 probe: call the mean tool and check each policy decision.

Arguments are COUNT=allow or COUNT=deny, for example `3=allow 4=deny`: send
that many values and expect that outcome. Exits non-zero on any mismatch, so
a rerun does not depend on someone reading the output.
"""
import json, os, sys
from urllib.error import HTTPError
from urllib.request import Request, urlopen

checks = []
for argument in sys.argv[1:]:
    count, _, expected = argument.partition("=")
    if not count.isdigit() or int(count) < 1 or expected not in ("allow", "deny"):
        raise SystemExit(f"bad argument {argument!r}; use COUNT=allow or COUNT=deny")
    checks.append((int(count), expected))
if not checks:
    raise SystemExit("nothing to check; pass arguments such as 3=allow 4=deny")

wrong = []
for n, expected in checks:
    values = list(range(1, n + 1))
    req = Request(os.environ["BROKER_URL"] + "/tools/mean", data=json.dumps({"values": values}).encode(), headers={"Content-Type": "application/json"})
    try:
        with urlopen(req, timeout=10) as r:
            status, text = r.status, r.read().decode()
    except HTTPError as e:
        status, text = e.code, e.read().decode()
    print("RESULT", n, "values ->", status, text[:300])
    try:
        body = json.loads(text)
    except ValueError:
        body = None
    if not isinstance(body, dict):
        body = {}
    if expected == "allow":
        ok = status == 200 and body == {"mean": sum(values) / n}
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
