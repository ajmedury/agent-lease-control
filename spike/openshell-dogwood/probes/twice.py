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
    """Returns (status, body dict). The status is None if no response arrived;
    the dict is empty if the body could not be read as a JSON object."""
    req = Request(os.environ["BROKER_URL"] + "/tools/mean", data=b'{"values":[1,2,3]}', headers={"Content-Type": "application/json"})
    try:
        response = urlopen(req, timeout=15)
    except HTTPError as e:
        response = e
    except (URLError, OSError, HTTPException) as e:
        print("RESULT", tag, "connection error", e, flush=True)
        return None, {}
    # The status is kept even if the body cannot be read: a 2xx with a broken
    # body is still a call that got through.
    status = response.status
    try:
        with response:
            raw = response.read()
    except (OSError, HTTPException) as e:
        print("RESULT", tag, status, "body unreadable:", type(e).__name__, flush=True)
        return status, {}
    # Replacement characters are for the log line only. The body is parsed
    # from a strict UTF-8 decoding, so a malformed or differently encoded body
    # never yields accepted fields.
    print("RESULT", tag, status, raw.decode(errors="replace")[:260], flush=True)
    try:
        body = json.loads(raw.decode("utf-8"))  # UTF-8 only; bytes would also accept UTF-16
    except (ValueError, RecursionError):  # RecursionError: nested too deeply to parse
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
