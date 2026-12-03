"""Typed v1 catalog web search over the worker's assigned broker transport."""

from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass
import re
from typing import TypedDict

from passport import broker_origin


SEARCH_PATH = "/tools/web-search/v1"
SEARCH_MAX_BYTES = 32 * 1024
CATALOG_KEY = re.compile(r"[a-z][a-z0-9-]{0,62}")
RESULT_DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}")


@dataclass(frozen=True)
class SearchRequest:
    query_id: str
    max_results: int

    @classmethod
    def from_assignment(cls, value):
        if not isinstance(value, dict) or set(value) != {"query_id", "max_results"}:
            raise ValueError("Invalid search fields")
        if not isinstance(value["query_id"], str) or not CATALOG_KEY.fullmatch(value["query_id"]):
            raise ValueError("Invalid catalog ID")
        if type(value["max_results"]) is not int or not 1 <= value["max_results"] <= 5:
            raise ValueError("Invalid result limit")
        return cls(**value)


class SearchResult(TypedDict):
    source_id: str
    title: str
    url: str
    snippet: str


def valid_https_url(url: str) -> bool:
    if not url.isascii() or any(char.isspace() or ord(char) < 32 or ord(char) == 127 or char == "\\" for char in url):
        return False
    scheme, hostname, port = broker_origin(url)
    return scheme == "https" and port == 443 and len(hostname) <= 253 and bool(RESULT_DOMAIN.fullmatch(hostname))


class WebSearchClient:
    def __init__(self, post: Callable[[str, dict, int], Awaitable[dict]]):
        self.post = post

    async def search(self, request: SearchRequest) -> list[SearchResult]:
        response = await self.post(SEARCH_PATH, asdict(request), SEARCH_MAX_BYTES)
        results = response.get("results")
        if set(response) != {"results"} or not isinstance(results, list) or len(results) > request.max_results:
            raise ValueError("Invalid search response")
        seen = set()
        for result in results:
            if not isinstance(result, dict) or set(result) != {"source_id", "title", "url", "snippet"}:
                raise ValueError("Invalid search result")
            if any(not isinstance(value, str) for value in result.values()):
                raise ValueError("Invalid search result text")
            source_id = result["source_id"]
            if (not source_id.strip() or source_id in seen or len(result["title"]) > 200
                    or len(result["snippet"]) > 600 or len(result["url"]) > 2048
                    or not valid_https_url(result["url"])):
                raise ValueError("Invalid search result")
            for value in result.values():
                value.encode("utf-8")
            seen.add(source_id)
        return results
