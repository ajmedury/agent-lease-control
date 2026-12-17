"""Stage 2 probe: the hook fails closed when the middleware stops.

Makes one call, waits 35 s for the operator to stop the middleware, then
calls again. Passes only if the first call succeeded and the second was
refused because the middleware could not be reached. Exit 1 means the check
failed; exit 2 means it was inconclusive.
"""
import json, os, sys, time
from http.client import HTTPException
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def call(tag):
    """Returns (status, body dict), or (None, {}) if no response was read."""
    req = Request(os.environ["BROKER_URL"] + "/tools/mean", data=b'{"values":[1,2,3]}', headers={"Content-Type": "application/json"})
    try:
        with urlopen(req, timeout=15) as r:
            status, raw = r.status, r.read()
    except HTTPError as e:
        try:
            status, raw = e.code, e.read()
        except (OSError, HTTPException) as broken:
            print("RESULT", tag, "connection error", type(broken).__name__, flush=True)
            return None, {}
    except (URLError, OSError, HTTPException) as e:
        print("RESULT", tag, "connection error", e, flush=True)
        return None, {}
    # A body that is not UTF-8 is an unreadable body, not a crash: the status
    # still decides the outcome.
    text = raw.decode(errors="replace")
    print("RESULT", tag, status, text[:260], flush=True)
    try:
        body = json.loads(text)
    except ValueError:
        body = None
    return status, body if isinstance(body, dict) else {}


def stop(code, message):
    print(message, file=sys.stderr)
    sys.exit(code)


first = call("middleware up")
if first[0] != 200 or set(first[1]) != {"mean"} or type(first[1]["mean"]) not in (int, float) \
        or first[1]["mean"] != 2.0:
    stop(2, "inconclusive: the call did not succeed while the middleware was up")
time.sleep(35)
status, body = call("middleware down")
if status is None:
    # The call never got an answer, so it says nothing about the hook.
    stop(2, "inconclusive: the second call failed to connect")
if 200 <= status < 300:
    # Any success is a call that got through, whatever its body.
    stop(1, "failed: the call still succeeded with the middleware down")
if status != 403 or body.get("error") != "middleware_failed":
    stop(2, "inconclusive: the second call was refused, but not as a middleware "
            "failure; was the middleware stopped in time?")
print("fail-closed probe passed")
