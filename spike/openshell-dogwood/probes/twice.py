import json, os, time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
def call(tag):
    req = Request(os.environ["BROKER_URL"] + "/tools/mean", data=b'{"values":[1,2,3]}', headers={"Content-Type": "application/json"})
    try:
        with urlopen(req, timeout=15) as r:
            print("RESULT", tag, r.status, r.read().decode(), flush=True)
    except HTTPError as e:
        print("RESULT", tag, e.code, e.read().decode()[:260], flush=True)
    except (URLError, OSError) as e:
        print("RESULT", tag, "connection error", e, flush=True)
call("middleware up")
time.sleep(35)
call("middleware down")
