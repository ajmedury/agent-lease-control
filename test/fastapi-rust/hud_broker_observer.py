"""Instrument the pinned broker only in the disposable acceptance Pod."""

from contextvars import ContextVar
from hashlib import sha256
import os
from pathlib import Path
import re

if __name__ == "__main__":
    if os.environ.get("MEETING_HUD_DISPOSABLE_FIXTURE") != "1":
        raise SystemExit("Requires a disposable recording broker")
    from broker import app, crawl
    import pinned_recording
    import serve

    send_request = crawl.opener.open
    exchange = crawl.token
    passport_issuance = ContextVar("passport_issuance", default=None)

    def capture_issuance(principal, deadline, alias):
        # The broker already verified this JTI and its exact grant. Keep only its digest
        # for correlation on the synchronous chat handler's provider dispatch.
        passport_issuance.set(sha256(principal.claims["jti"].encode()).hexdigest())
        return exchange(principal, deadline, alias)

    crawl.token = capture_issuance

    def counted(request, *args, **kwargs):
        trace = request.get_header("X-request-id", "")
        print(
            "chat_dispatch_attempt",
            trace if re.fullmatch(r"[0-9a-f]{32}", trace) else "invalid",
            passport_issuance.get() or "missing",
            flush=True,
        )
        return send_request(request, *args, **kwargs)

    crawl.opener.open = counted
    start = serve.run

    def start_recorders():
        # The pinned entry point configured the default success adapter and checked that
        # live AgentCore is disabled. Select its original timeout adapter for one trusted
        # catalog query, leaving the Pod, Service, credentials, and counters intact.
        success = app.state.web_search_adapter
        timeout = pinned_recording.RecordingSearch(Path("/tmp/search-timeouts"), "timeout")

        def search(**arguments):
            adapter = timeout if arguments["query"] == "synthetic delayed search" else success
            return adapter(**arguments)

        app.state.web_search_adapter = search
        start()

    serve.run = start_recorders
    pinned_recording.main()
