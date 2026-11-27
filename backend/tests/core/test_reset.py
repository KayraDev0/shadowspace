"""`was_reset` against what httpx really raises; the server is local."""

import asyncio
import socket
import struct

import httpx
import pytest

from app.core.ports import was_reset


async def failure(scheme: str, *, rst: bool) -> Exception:
    async def hang_up(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(100)
        if rst:
            linger = struct.pack("ii", 1, 0)
            writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
        writer.close()

    async with await asyncio.start_server(hang_up, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        async with httpx.AsyncClient(trust_env=False) as client:
            try:
                await client.get(f"{scheme}://127.0.0.1:{port}/")
            except httpx.TransportError as exc:
                return exc
    raise AssertionError("the request should have failed")


@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize("rst", [True, False])
async def test_reset_and_cut_connections(scheme: str, rst: bool) -> None:
    assert was_reset(await failure(scheme, rst=rst))


def test_silence_and_refusal_are_not_resets() -> None:
    assert not was_reset(httpx.ReadTimeout("slow"))
    assert not was_reset(httpx.ConnectTimeout("slow"))
    assert not was_reset(ConnectionRefusedError())
