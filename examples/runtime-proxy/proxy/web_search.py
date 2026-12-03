"""Catalog-bound Web Search for the synthetic Crawl profile."""

import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import boto3
from botocore.config import Config
from botocore.exceptions import ConnectTimeoutError, ReadTimeoutError
from botocore.session import get_session
from fastapi import HTTPException
from fastapi.responses import JSONResponse

SEARCH_PATH = "/tools/web-search/v1"
QUERY_ID = re.compile(r"[a-z][a-z0-9-]{0,62}")
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}")
MAX_REQUEST = 1024
MAX_RESPONSE = 32 * 1024
MIN_REMAINING = 4
SEARCH_SECONDS = 2


@dataclass(frozen=True)
class Query:
    text: str
    domains: tuple[str, ...]


def catalog(config):
    if not isinstance(config, dict) or type(config.get("enabled", False)) is not bool:
        raise ValueError("Invalid Web Search configuration")
    if not config.get("enabled"):
        return {}
    entries = config.get("catalog")
    if not isinstance(entries, dict) or not entries:
        raise ValueError("Web Search requires an operator catalog")
    result = {}
    for name, entry in entries.items():
        if not QUERY_ID.fullmatch(name) or not isinstance(entry, dict) or set(entry) != {"query", "domains"}:
            raise ValueError("Invalid Web Search catalog entry")
        text, domains = entry["query"], entry["domains"]
        if (
            not isinstance(text, str) or not text.strip() or len(text.encode("utf-8")) > 1024
            or not isinstance(domains, list) or not 1 <= len(domains) <= 10
            or any(not isinstance(domain, str) or len(domain) > 253 or not DOMAIN.fullmatch(domain) for domain in domains)
        ):
            raise ValueError("Invalid Web Search query or domain policy")
        result[name] = Query(text, tuple(domains))
    return result



class AgentCoreSearch:
    """Call the AWS-managed search tool once with broker-owned configuration."""

    def __init__(self, region):
        if not isinstance(region, str) or not re.fullmatch(r"[a-z]{2}(?:-[a-z]+)+-[1-9][0-9]*", region):
            raise ValueError("Live Web Search requires an operator-pinned AWS region")
        model = get_session().get_service_model("bedrock-agentcore")
        if "InvokeWebSearch" not in model.operation_names:
            raise ValueError("The pinned AWS SDK must support InvokeWebSearch")
        self.region = region

    def __call__(self, *, query, domains, max_results, timeout):
        # Both socket waits are bounded. The request middleware separately caps elapsed time.
        client = boto3.client(
            "bedrock-agentcore", region_name=self.region,
            config=Config(
                connect_timeout=timeout / 2, read_timeout=timeout / 2,
                retries={"total_max_attempts": 1}, ignore_configured_endpoint_urls=True,
            ),
        )
        try:
            return client.invoke_web_search(
                webSearchId="web-search.v1", searchQuery=query, maxResults=max_results,
                filters={"domainFilter": {"include": list(domains)}},
            )
        except (ConnectTimeoutError, ReadTimeoutError):
            raise TimeoutError("AgentCore search timed out") from None
        finally:
            client.close()


def live_adapter(config, enabled_catalog):
    enabled = config.get("agentCoreEnabled", False)
    if type(enabled) is not bool:
        raise ValueError("agentCoreEnabled must be a boolean")
    if not enabled:
        return None
    if not enabled_catalog:
        raise ValueError("AgentCore Web Search requires an enabled catalog")
    return AgentCoreSearch(config.get("agentCoreRegion"))


def parameters(body):
    def object_pairs(pairs):
        value = dict(pairs)
        if len(value) != len(pairs):
            raise ValueError("Duplicate field")
        return value

    try:
        value = json.loads(body.decode("utf-8"), object_pairs_hook=object_pairs)
        if type(value) is not dict or set(value) != {"query_id", "max_results"}:
            raise ValueError
        name, count = value["query_id"], value["max_results"]
        if not isinstance(name, str) or not QUERY_ID.fullmatch(name) or type(count) is not int or not 1 <= count <= 5:
            raise ValueError
        return name, count
    except (ValueError, RecursionError):
        raise HTTPException(422, "Invalid Web Search request") from None


def approved_url(url, domains):
    if (
        not isinstance(url, str) or not 0 < len(url) <= 2048 or not url.isascii()
        or any(ord(char) <= 32 or ord(char) == 127 or char == "\\" for char in url)
    ):
        return False
    try:
        parts = urlsplit(url)
        return (parts.scheme == "https" and parts.hostname in domains
                and parts.username is None and parts.password is None and parts.port in (None, 443))
    except ValueError:
        return False


def normalize(raw, query, limit):
    if not isinstance(raw, dict) or not isinstance(raw.get("results"), list):
        raise ValueError("Invalid Web Search envelope")
    results = []
    response = JSONResponse({"results": results})
    for row in raw["results"][:100]:
        if not isinstance(row, dict):
            raise ValueError("Invalid Web Search result")
        title, snippet, url = row.get("title"), row.get("text"), row.get("url")
        if not isinstance(title, str) or not isinstance(snippet, str):
            raise ValueError("Invalid Web Search text")
        if not approved_url(url, query.domains):
            continue
        results.append({"source_id": f"web-{len(results) + 1}", "title": title[:200],
                        "url": url, "snippet": snippet[:600]})
        candidate = JSONResponse({"results": results})
        if len(candidate.body) > MAX_RESPONSE:
            break
        response = candidate
        if len(results) == limit:
            break
    return response
