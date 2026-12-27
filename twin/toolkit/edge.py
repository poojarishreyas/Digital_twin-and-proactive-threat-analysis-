"""Stands in for the host's public address: forwards only the published ports.

EDGE_ROUTES="8080=gateway:8000,5432=db:5432"
"""
import asyncio
import os
import socket


async def pump(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except OSError:
        pass
    finally:
        writer.close()


def handler(host, port):
    async def handle(reader, writer):
        try:
            up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(host, port), 5)
        except (OSError, asyncio.TimeoutError):
            writer.close()
            return
        await asyncio.gather(pump(reader, up_writer), pump(up_reader, writer))
    return handle


async def main():
    # Listen on the internet side only, so app services gain no extra route.
    address = socket.gethostbyname("public-host")
    for route in filter(None, os.environ["EDGE_ROUTES"].split(",")):
        listen, target = route.split("=")
        host, port = target.rsplit(":", 1)
        await asyncio.start_server(handler(host, int(port)), address, int(listen))
        print(f"{address}:{listen} -> {target}")
    await asyncio.Event().wait()


asyncio.run(main())
