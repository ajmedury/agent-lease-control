"""Check that the workload holds OpenShell's placeholder, not the LiteLLM key.

Never prints or sends the value unless it is a placeholder: if isolation
failed, the value would be the real key.
"""
import hashlib, json, os
from urllib.error import HTTPError
from urllib.request import Request, urlopen

PLACEHOLDER_PREFIX = "openshell:resolve:env:"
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
            print("RESULT", label, r.status, json.load(r)["choices"][0]["message"]["content"])
    except HTTPError as e:
        print("RESULT", label, e.code, e.read().decode()[:200])


chat("placeholder from env", key)
chat("made-up key", "sk-not-a-real-key")
