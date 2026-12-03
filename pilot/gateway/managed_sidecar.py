"""Run the Pod-local Runtime connection behind per-Pod TLS-PSK."""

import asyncio
import ssl
import sys
from pathlib import Path

from managed_transport import CIPHER, IDENTITY


async def listen(port, key_file, *, interface="0.0.0.0", ingress_port=18443):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers(CIPHER)

    def lookup(identity):
        if identity != IDENTITY:
            return b""
        try:
            key = key_file.read_bytes()
        except OSError:
            return b""
        return key if len(key) == 32 else b""

    context.set_psk_server_callback(lookup)
    while not lookup(IDENTITY):
        await asyncio.sleep(0.25)

    async def copy(reader, writer):
        while data := await reader.read(16384):
            writer.write(data)
            await writer.drain()

    async def handle(client, socket):
        try:
            async with asyncio.timeout(10):
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                try:
                    tasks = (asyncio.create_task(copy(client, writer)), asyncio.create_task(copy(reader, socket)))
                    try:
                        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                    finally:
                        for task in tasks:
                            task.cancel()
                        await asyncio.gather(*tasks, return_exceptions=True)
                finally:
                    writer.close()
        except (OSError, TimeoutError):
            pass
        finally:
            socket.close()

    return await asyncio.start_server(handle, interface, ingress_port, ssl=context,
                                      ssl_handshake_timeout=3, ssl_shutdown_timeout=0.5)


async def serve(port):
    async with await listen(port, Path("/run/worker-ingress/key")) as server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(serve(int(sys.argv[1])))
