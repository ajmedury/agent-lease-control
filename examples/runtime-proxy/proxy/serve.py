"""Start the broker with native TLS in authenticated mode."""

import os
from pathlib import Path

import uvicorn

from broker import app, policy

def run():
    tls = {}
    if policy["mode"] in {"aws", "lifecycle-mean", "lifecycle-chat"}:
        secrets = Path(os.environ.get("BROKER_SECRETS", "/secrets"))
        tls = {
            "ssl_certfile": str(secrets / "tls.crt"),
            "ssl_keyfile": str(secrets / "tls.key"),
        }
    uvicorn.run(
        app, host="0.0.0.0", port=8080, workers=1, limit_concurrency=8,
        access_log=False, proxy_headers=False, **tls,
    )


if __name__ == "__main__":
    run()
