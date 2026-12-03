"""Consume an operator-delivered passport without interpreting its claims."""

import ipaddress
import os
import re
import stat
from urllib.parse import urlsplit


class PassportError(Exception):
    pass


def broker_origin(url):
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username is not None:
        raise ValueError("Invalid broker origin.")
    host = parts.hostname
    authority = f"[{host}]" if ":" in host else host
    if parts.port is not None:
        authority += f":{parts.port}"
    if parts.netloc.lower() != authority:
        raise ValueError("Invalid broker origin.")
    port = parts.port if parts.port is not None else (443 if parts.scheme == "https" else 80)
    return parts.scheme, host, port


def open_readonly(path, flags):
    return os.open(path, flags | os.O_NONBLOCK)


def read_passport(path):
    try:
        with open(path, encoding="ascii", opener=open_readonly) as file:
            if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                raise PassportError("Passport must be delivered in a regular file.")
            data = file.read(8194)
            token = data.strip()
    except (OSError, UnicodeError):
        raise PassportError("Passport file is unreadable.") from None
    if len(data) > 8193 or len(token) > 8192 or not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token):
        raise PassportError("Passport file has an invalid bearer token.")
    return token


class Passport:
    def __init__(self, broker, path, *, allow_loopback_http=False):
        if not path:
            raise PassportError("Passport file is required in authenticated mode.")
        self.path = path
        self.origin = broker_origin(broker)
        self.seen = set()
        scheme, host, _ = self.origin
        if scheme != "https":
            try:
                loopback = ipaddress.ip_address(host).is_loopback
            except ValueError:
                loopback = False
            if not (allow_loopback_http and loopback):
                raise PassportError("Authenticated broker requests require HTTPS.")

    def authorization(self, url):
        if broker_origin(url) != self.origin:
            raise PassportError("Passport request refused outside the configured broker origin.")
        token = read_passport(self.path)
        self.seen.add(token)
        return f"Bearer {token}"

    def sign_model_request(self, request, **kwargs):
        request.headers["Authorization"] = self.authorization(request.url)

    def redact(self, text):
        for token in sorted(self.seen, key=len, reverse=True):
            text = text.replace(token, "[redacted]")
        return text
