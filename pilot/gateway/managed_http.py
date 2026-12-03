"""HTTP boundary for the managed Meeting HUD assignment route."""

import asyncio
import base64
import json
import time
from datetime import datetime
from ipaddress import ip_address
from uuid import UUID

import h11
from fastapi import Response

from managed_transport import BindingChanged, deliver_assignment

PATH = b"/v1/investigations"
MAX_BODY = 131072
RESPONSE_HEADERS = {b"content-type", b"content-encoding"}


def assignment_budget(body):
    envelope = json.loads(body)
    packet = envelope["packet"]
    assignment = json.loads(base64.urlsafe_b64decode(packet + "=" * (-len(packet) % 4)))
    deadline = datetime.fromisoformat(assignment["deadline_at"])
    if deadline.utcoffset() is None:
        raise ValueError("Expected offset-aware assignment deadline")
    # The Runtime verifies the packet signature. The parsed deadline can only
    # shorten the gateway budget, and the original envelope stays untouched.
    return min(8.0, deadline.timestamp() - time.time())


async def forward_assignment(request, route, recheck, request_id, error, headers):
    if request.method != "POST" or request.scope["raw_path"] != PATH or request.scope["query_string"]:
        return error(request_id, 404, "not_found")
    try:
        expected = {"managed", "address", "port", "pod_uid", "grant_id", "key"}
        if set(route) != expected or route["managed"] is not True or route["port"] != 18443:
            raise ValueError("Invalid managed route")
        address = str(ip_address(route["address"]))
        UUID(route["pod_uid"])
        UUID(route["grant_id"])
        key = base64.b64decode(route["key"], validate=True)
        if len(key) != 32:
            raise ValueError("Invalid key")
    except (ValueError, TypeError, AttributeError):
        return error(request_id, 503, "unavailable")

    loop = asyncio.get_running_loop()
    deadline = loop.time() + 8.0
    try:
        async with asyncio.timeout_at(deadline) as overall:
            body = bytearray()
            async for chunk in request.stream():
                if len(body) + len(chunk) > MAX_BODY:
                    return error(request_id, 413, "body_too_large")
                body.extend(chunk)
            try:
                budget = assignment_budget(body)
            except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
                return error(request_id, 400, "invalid_request")
            if budget <= 0:
                raise TimeoutError
            deadline = min(deadline, loop.time() + budget)
            overall.reschedule(deadline)

            conn = h11.Connection(h11.CLIENT)
            outgoing = conn.send(h11.Request(method=b"POST", target=PATH, headers=[
                (b"host", b"localhost"), (b"content-type", b"application/json"),
                (b"connection", b"close"), (b"content-length", str(len(body)).encode()),
            ])) + conn.send(h11.Data(data=body)) + conn.send(h11.EndOfMessage())

            async def bound():
                current = await recheck()
                if loop.time() >= deadline:
                    raise TimeoutError
                return current == route

            async with deliver_assignment(address, route["port"], key, outgoing, bound, timeout=deadline - loop.time()) as stream:
                return await read_reply(conn, stream, headers(request_id))
    except BindingChanged:
        return error(request_id, 404, "not_found")
    except TimeoutError:
        return error(request_id, 504, "upstream_timeout")
    except RuntimeError:
        return error(request_id, 503, "unavailable")
    except (OSError, h11.ProtocolError):
        return error(request_id, 502, "upstream_unavailable")


async def read_reply(conn, stream, headers):
    response = None
    body = bytearray()
    while True:
        event = conn.next_event()
        if event is h11.NEED_DATA:
            conn.receive_data(await stream.read(16384))
        elif isinstance(event, h11.Response):
            response = event
        elif isinstance(event, h11.Data) and len(body) + len(event.data) <= MAX_BODY:
            body.extend(event.data)
        elif isinstance(event, h11.EndOfMessage) and response is not None:
            return Response(bytes(body), status_code=response.status_code, headers={
                **headers, **{key.decode(): value.decode("latin-1")
                             for key, value in response.headers if key in RESPONSE_HEADERS},
            })
        else:
            raise h11.RemoteProtocolError("Unexpected managed response")
