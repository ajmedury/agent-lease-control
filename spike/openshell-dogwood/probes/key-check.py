"""Check that the workload holds OpenShell's placeholder, not the LiteLLM key.

Never prints or sends the value unless it is a placeholder: if isolation
failed, the value would be the real key.
"""
import hashlib, json, os
from urllib.error import HTTPError
from urllib.request import Request, urlopen

PLACEHOLDER_PREFIX = "openshell:resolve:env:"
MOCK_REPLY = "The mean is 4.0."  # the mock_response in litellm.yaml
key = os.environ.get("LITELLM_API_KEY", "")
is_placeholder = key.startswith(PLACEHOLDER_PREFIX)
print("ENV is placeholder:", is_placeholder)
print("ENV sha:", hashlib.sha256(key.encode()).hexdigest()[:16])
print("ENV other keys:", sorted(k for k in os.environ if "LITELLM" in k or "API_KEY" in k))
if not is_placeholder:
    # Stop before any request: the value may be the real key.
    raise SystemExit("LITELLM_API_KEY is not an OpenShell placeholder")


def chat(label, bearer):
    req = Request("http://litellm.litellm.svc.cluster.local:4000/v1/chat/completions",
                  data=json.dumps({"model": "local-mock", "messages": [{"role": "user", "content": "mean of 2, 4, 6?"}]}).encode(),
                  headers={"Content-Type": "application/json", "Authorization": "Bearer " + bearer})
    try:
        with urlopen(req, timeout=20) as r:
            # The reply text is not printed either: it is response-controlled,
            # and this request carried the real key upstream.
            text = json.load(r)["choices"][0]["message"]["content"]
            expected = text == MOCK_REPLY
            print("RESULT", label, r.status, "mock reply" if expected else "other reply")
            return r.status, "mock" if expected else "other"
    except HTTPError as e:
        # Only the status and error type are printed. On the placeholder call
        # the supervisor has swapped in the real key, and an error body could
        # quote it back.
        try:
            kind = json.loads(e.read().decode())["error"]["type"]
        except (ValueError, KeyError, TypeError):
            kind = ""
        # The type is response-controlled too, so only known values are kept.
        kind = kind if kind in ("no_db_connection", "auth_error") else "other"
        print("RESULT", label, e.code, kind)
        return e.code, kind


# The placeholder must work, because the supervisor swaps in the real key, and
# a made-up key must be refused. Anything else is a failed check.
accepted = chat("placeholder from env", key)
refused = chat("made-up key", "sk-not-a-real-key")
if accepted != (200, "mock"):
    # A 200 with some other reply came from a different route or model, so it
    # does not show the placeholder reaching the mock route.
    raise SystemExit(f"placeholder call returned {accepted[0]} {accepted[1]}; "
                     "expected 200 with the mock reply")
# The refusal must come from LiteLLM and be about the key. OpenShell's own
# denials are also 403s, but their body has no LiteLLM error type. LiteLLM
# with no database cannot look up an unknown key and answers 400
# no_db_connection; with a database it answers 401 auth_error.
if refused not in ((400, "no_db_connection"), (401, "auth_error")):
    raise SystemExit(f"inconclusive: made-up key returned {refused[0]} {refused[1]}; "
                     "expected LiteLLM to refuse the key")
print("Placeholder accepted and made-up key refused.")
