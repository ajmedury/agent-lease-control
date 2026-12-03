"""Server-side client for authenticated Booking Walk routes."""
import json
import re
import ssl
from dataclasses import dataclass
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, Request, build_opener

_SCOPE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_CUSTOMER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")


@dataclass(frozen=True)
class CustomerSession:
    """Identity supplied by the host application's verified session middleware."""

    tenant: str
    customer_id: str


class _RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class WalkClient:
    def __init__(self, origin: str, tenant: str, *, manager_token: str, inbox_token: str,
                 ca_file: str | None = None):
        parsed = urlsplit(origin)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or parsed.path not in ("", "/")
                or parsed.query or parsed.fragment or not _SCOPE.fullmatch(tenant)):
            raise ValueError("Expected a private HTTPS origin and tenant")
        if not manager_token or not inbox_token or manager_token == inbox_token:
            raise ValueError("Expected distinct manager and inbox credentials")
        self._base = f"https://{parsed.netloc}/v1/tenants/{tenant}/scheduled-jobs"
        self._tenant = tenant
        self._manager_token = manager_token
        self._inbox_token = inbox_token
        self._http = build_opener(
            HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)), _RejectRedirects()
        )

    def schedule(self, session: CustomerSession, key: str, *, venue: str, occurrences: list,
                 execution_window_seconds: int = 60, handoff_seconds: int = 900):
        url = self._job(session, key)
        spec = {
            "mode": "walk", "venue": venue, "customer_id": session.customer_id,
            "occurrences": occurrences, "execution_window_seconds": execution_window_seconds,
            "handoff_seconds": handoff_seconds,
        }
        return self._request(url, "PUT", self._manager_token, body=spec)

    def handoffs(self, session: CustomerSession, key: str):
        url = self._job(session, key) + "/handoffs"
        return self._request(url, "GET", self._inbox_token,
                             headers={"X-Booking-Customer": session.customer_id})["items"]

    def _job(self, session: CustomerSession, key: str):
        if (session.tenant != self._tenant or not _CUSTOMER.fullmatch(session.customer_id)
                or not _SCOPE.fullmatch(key)):
            raise ValueError("Expected a matching authenticated customer and job key")
        return f"{self._base}/{key}"

    def _request(self, url, method, token, *, body=None, headers=None):
        request_headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        request_headers.update(headers or {})
        data = None
        if body is not None:
            request_headers["Content-Type"] = "application/json"
            data = json.dumps(body, separators=(",", ":")).encode()
        request = Request(url, data=data, headers=request_headers, method=method)
        with self._http.open(request, timeout=5) as response:
            payload = response.read(65537)
            if len(payload) > 65536:
                raise ValueError("Oversized Control Plane response")
            return json.loads(payload)
