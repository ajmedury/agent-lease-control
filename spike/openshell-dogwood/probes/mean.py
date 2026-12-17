import json, os, sys
from urllib.error import HTTPError
from urllib.request import Request, urlopen
for n in map(int, sys.argv[1:]):
    req = Request(os.environ["BROKER_URL"] + "/tools/mean", data=json.dumps({"values": list(range(1, n + 1))}).encode(), headers={"Content-Type": "application/json"})
    try:
        with urlopen(req, timeout=10) as r:
            print("RESULT", n, "values ->", r.status, r.read().decode())
    except HTTPError as e:
        print("RESULT", n, "values ->", e.code, e.read().decode()[:300])
