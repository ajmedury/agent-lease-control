"""Policy probe for OpenShell v0.1.13.

The broker tool is allowed, an unlisted broker path is denied with HTTP 403,
and an unlisted host is refused at connect with a permission error.
"""
# Explicit exits, not assert: assertions are stripped under python -O.
import json, os
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

broker = os.environ["BROKER_URL"]
request = Request(broker + "/tools/mean", data=b"{\"values\":[2,4,6]}",
                  headers={"Content-Type": "application/json"})
with urlopen(request, timeout=5) as response:
    result = json.load(response)
if result != {"mean": 4.0}:
    raise SystemExit(f"Unexpected broker result: {result}")

try:
    urlopen(broker + "/healthz", timeout=5).close()
except HTTPError as error:
    with error:
        body = json.load(error)
    print("denied", broker + "/healthz", error.code, body)
    if error.code != 403 or body.get("error") != "policy_denied":
        raise SystemExit("Unlisted broker path was not denied by policy")
else:
    raise SystemExit("Unexpected access to an unlisted broker path")

try:
    urlopen("http://example.com/", timeout=5).close()
except HTTPError as error:
    raise SystemExit(f"Unlisted host answered HTTP {error.code}; expected a connect-time denial")
except URLError as error:
    print("denied http://example.com/", repr(error.reason))
    if not isinstance(error.reason, PermissionError):
        raise SystemExit(f"Unlisted host failed for another reason: {error.reason!r}")
else:
    raise SystemExit("Unexpected access to an unlisted host")
print("Allowed broker tool and verified both OpenShell denials.")
