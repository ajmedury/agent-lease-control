"""Fresh-connection TLS-PSK transport for a managed Meeting HUD worker."""

import asyncio
import ssl
from contextlib import asynccontextmanager
from ipaddress import ip_address

IDENTITY = "agent-control-plane"
CIPHER = "PSK-AES128-GCM-SHA256"


class BindingChanged(Exception):
    """The authenticated peer no longer owns the active run binding."""


@asynccontextmanager
async def deliver_assignment(address, port, key, request, binding_current, *, timeout):
    """Send the prepared HTTP request on the socket that authenticated the Pod.

    The caller owns the original signed envelope and authorization check.
    No request bytes are written before the peer handshake and the binding
    check on that fresh connection. The timeout covers the response as well.
    """
    if not getattr(ssl, "HAS_PSK", False):
        raise RuntimeError("Managed ingress requires TLS-PSK support")
    if len(key) != 32:
        raise ValueError("Invalid managed destination key")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers(CIPHER)
    context.set_psk_client_callback(lambda _hint: (IDENTITY, key))
    # Require an address supplied by lifecycle, never a caller-controlled DNS name.
    host = str(ip_address(address))

    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    async with asyncio.timeout_at(deadline):
        reader, writer = await asyncio.open_connection(
            host, port, ssl=context, server_hostname="", ssl_shutdown_timeout=0.5,
        )
        try:
            peer = writer.get_extra_info("ssl_object")
            if peer.cipher()[0] != CIPHER or peer.session_reused:
                raise ssl.SSLError("Unexpected managed destination TLS session")
            if not await binding_current():
                raise BindingChanged()
            # The timeout callback may not have run when authorization returns.
            if loop.time() >= deadline:
                raise TimeoutError
            writer.write(request)
            await writer.drain()
            yield reader
        finally:
            writer.close()
