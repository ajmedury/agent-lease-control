"""Bounded Meeting HUD chat and separate hosted credentials."""

import json
import re
import ssl
import time
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

import jwt
from fastapi import HTTPException

from admission import NoRedirect, identifier, public_keys, rsa_public_key
from lifecycle import Deadline
from lifecycle_dogwood import LABEL

MAX_REPLY = 65_536
ALIAS = re.compile(r"[a-z][a-z0-9-]{0,62}")


class CrawlChat:
    def __init__(self, config, registry, passport_audience):
        self.registry = registry
        self.max_tokens = config["maxTokens"]
        self.provider_timeout = config["providerTimeoutMs"] / 1000
        hosted = config.get("litellm", {})
        enabled = hosted.get("enabled", False)
        self.enabled = enabled is True
        if (
            type(enabled) is not bool
            or type(self.max_tokens) is not int or not 1 <= self.max_tokens <= 512
            or type(config["providerTimeoutMs"]) is not int or not 0.25 <= self.provider_timeout <= 5
        ):
            raise ValueError("Invalid Crawl chat limits")
        if not self.enabled:
            return

        self.url = hosted["endpoint"]
        endpoint = urlsplit(self.url)
        self.virtual_keys = hosted.get("virtualKeyFiles")
        self.tenants = hosted["tenants"]
        if (
            endpoint.scheme != "https" or not endpoint.hostname or endpoint.path != "/v1/chat/completions"
            or endpoint.username or endpoint.password or endpoint.query or endpoint.fragment
            or not isinstance(self.tenants, dict) or not self.tenants
        ):
            raise ValueError("Invalid hosted LiteLLM binding")
        teams = set()
        for tenant, binding in self.tenants.items():
            team, aliases = binding["team"], binding["aliases"]
            if (
                not re.fullmatch(LABEL, tenant) or not identifier(team) or team in teams
                or not isinstance(aliases, list) or not aliases
                or any(not isinstance(alias, str) or not ALIAS.fullmatch(alias) for alias in aliases)
            ):
                raise ValueError("Invalid tenant team or alias assignment")
            teams.add(team)
        if self.virtual_keys is None:
            self.issuer = hosted["issuer"]
            self.audience = hosted["audience"]
            self.keys_file = Path(hosted["keysFile"])
            if not identifier(self.issuer) or not identifier(self.audience) or self.audience == passport_audience:
                raise ValueError("Invalid hosted identity")
            public_keys(self.keys_file, "RS256", rsa_public_key)
        elif (any(field in hosted for field in ("issuer", "audience", "keysFile"))
              or not isinstance(self.virtual_keys, dict) or set(self.virtual_keys) != set(self.tenants)
              or any(not isinstance(keys, dict) or set(keys) != set(self.tenants[tenant]["aliases"])
                     or any(not isinstance(path, str) or not Path(path).is_absolute() for path in keys.values())
                     for tenant, keys in self.virtual_keys.items())):
            raise ValueError("Expected one credential file per tenant and model alias")
        context = ssl.create_default_context(cafile=hosted.get("caFile"))
        self.opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirect())

    @staticmethod
    def deadline(headers, clock, monotonic):
        values = headers.getlist("x-broker-deadline-ms")
        if len(values) != 1 or not re.fullmatch(r"[0-9]{13}", values[0]):
            raise HTTPException(422, "An absolute broker deadline is required")
        expires_at = int(values[0]) / 1000
        if expires_at > clock() + 8:
            raise HTTPException(422, "Broker deadline exceeds Crawl budget")
        return Deadline(expires_at, clock, monotonic, max_duration=8)

    def arguments(self, principal, alias, request):
        binding = self.tenants.get(principal.tenant)
        if not binding or alias not in binding["aliases"]:
            raise HTTPException(403, "Model alias unavailable")
        if request.get("model", alias) != alias:
            raise HTTPException(403, "Model alias mismatch")
        messages = request.get("messages")
        limit = request.get("max_tokens", self.max_tokens)
        try:
            if (
                set(request) - {"messages", "model", "max_tokens"}
                or type(limit) is not int or not 1 <= limit <= self.max_tokens
                or type(messages) is not list or len(messages) not in (1, 2)
                or any(type(msg) is not dict or set(msg) != {"role", "content"} for msg in messages)
                or [msg["role"] for msg in messages] not in (["user"], ["system", "user"])
                or any(not isinstance(msg["content"], str) or not msg["content"].strip() for msg in messages)
                or sum(len(msg["content"].encode("utf-8")) for msg in messages) > 16_384
            ):
                raise ValueError
        except (ValueError, TypeError):
            raise HTTPException(422, "Expected bounded plain-text chat messages") from None
        return {"model": alias, "messages": messages, "max_tokens": limit, "stream": False}

    def authorization_deadline(self, principal, deadline):
        return min(deadline.expires_at, principal.claims["exp"], principal.grant_expires)

    def require_budget(self, principal, deadline, token_expiry=None):
        now = time.time()
        expiry = self.authorization_deadline(principal, deadline)
        if token_expiry is not None:
            expiry = min(expiry, token_expiry)
        if min(deadline.remaining(), expiry - now) < self.provider_timeout:
            raise HTTPException(504, "Insufficient budget for hosted dispatch")

    def token(self, principal, deadline, alias):
        claims = principal.claims
        expires_by = int(self.authorization_deadline(principal, deadline))
        try:
            if self.virtual_keys is not None:
                path = Path(self.virtual_keys[principal.tenant][alias])
                with path.open("r", encoding="ascii") as source:
                    credential = source.read(513).strip()
                if not re.fullmatch(r"sk-[a-zA-Z0-9_-]{16,500}", credential):
                    raise ValueError("Invalid LiteLLM virtual key")
                return credential, expires_by
            result = self.registry.exchange_litellm({
                "grant_id": claims["grant_id"], "audience": self.audience, "expires_by": expires_by,
            }, min(2, deadline.require()))
            token = result["access_token"]
            if result["token_type"] != "Bearer" or not isinstance(token, str) or not 0 < len(token) <= 8192:
                raise ValueError
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256" or header.get("typ") != "litellm-access+jwt" or not identifier(header.get("kid")):
                raise ValueError
            key = public_keys(self.keys_file, "RS256", rsa_public_key)[header["kid"]]
            verified = jwt.decode(token, key, algorithms=["RS256"], issuer=self.issuer, audience=self.audience,
                                  options={"strict_aud": True, "require": ["sub", "iat", "exp", "jti"]})
            if (
                verified["sub"] != claims["sub"] or verified.get("tenant_id") != principal.tenant
                or verified.get("team_id") != self.tenants[principal.tenant]["team"]
                or verified.get("run_id") != claims["run_id"]
                or not identifier(verified["jti"])
                or type(verified["iat"]) is not int or type(verified["exp"]) is not int
                or not 0 < verified["exp"] - verified["iat"] <= 30 or verified["exp"] > expires_by
            ):
                raise ValueError
            return token, verified["exp"]
        except Exception:
            raise HTTPException(503, "Hosted identity unavailable") from None

    def complete(self, payload, token, request_id):
        request = Request(self.url, data=json.dumps(payload).encode(), headers={
            "Authorization": "Bearer " + token, "Content-Type": "application/json", "Cache-Control": "no-store",
            "X-Request-ID": request_id,
        })
        with self.opener.open(request, timeout=self.provider_timeout) as response:
            raw = response.read(MAX_REPLY + 1)
        if len(raw) > MAX_REPLY:
            raise ValueError("Oversized hosted response")
        choice, = json.loads(raw)["choices"]
        message = choice["message"]
        if message["role"] != "assistant" or not isinstance(message["content"], str) or message.get("tool_calls"):
            raise ValueError("Invalid hosted response")
        reason = choice["finish_reason"]
        if reason not in ("stop", "length", "content_filter"):
            raise ValueError("Invalid completion disposition")
        return {
            "id": request_id, "object": "chat.completion", "model": payload["model"],
            "choices": [{"index": 0, "message": {"role": "assistant", "content": message["content"]},
                         "finish_reason": reason}],
        }
