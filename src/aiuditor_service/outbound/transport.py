"""Outbound TEST transport. Both protocols authenticate the same TLS origin."""

import asyncio
import ssl

import httpx
from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated

PORT = 443
PATH = "/test/aiuditor/v1/events"
QUIC_TIMEOUT = 3


class Rejected(Exception):
    """The peer refused the operation."""


def check_status(status):
    if not 200 <= status < 300:
        raise Rejected("Delivery refused")


class Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.reply = asyncio.get_running_loop().create_future()
        self.stream = None

    def quic_event_received(self, event):
        if self.reply.done():
            return
        if isinstance(event, ConnectionTerminated):
            self.reply.cancel()
            return
        for item in self.http.handle_event(event):
            if isinstance(item, HeadersReceived) and item.stream_id == self.stream:
                self.reply.set_result(dict(item.headers))
                return

    async def post(self, host, headers, body):
        self.stream = self._quic.get_next_available_stream_id()
        fields = [
            (b":method", b"POST"), (b":scheme", b"https"),
            (b":authority", host.encode()), (b":path", PATH.encode()),
        ]
        fields.extend((key.encode(), value.encode()) for key, value in headers.items())
        self.http.send_headers(self.stream, fields)
        self.http.send_data(self.stream, body, end_stream=True)
        self.transmit()
        await asyncio.wait([self.reply])
        if self.reply.cancelled():
            raise ConnectionError("Peer disconnected before acknowledgement")
        result = self.reply.result()
        status = result.get(b":status", b"")
        if len(status) != 3 or not status.isdigit():
            raise Rejected("Invalid HTTP/3 status")
        check_status(int(status))


async def quic_post(host, headers, body, ca_file):
    config = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN,
                               cafile=ca_file, verify_mode=ssl.CERT_REQUIRED)
    async with connect(host, PORT, configuration=config, create_protocol=Client) as peer:
        return await peer.post(host, headers, body)


async def tcp_post(host, headers, body, ca_file):
    context = ssl.create_default_context(cafile=ca_file)
    async with httpx.AsyncClient(verify=context, trust_env=False) as client:
        async with client.stream("POST", f"https://{host}:{PORT}{PATH}",
                                 headers=headers, content=body) as response:
            check_status(response.status_code)


async def deliver(host, token, body, ca_file=None):
    headers = {"authorization": f"Bearer {token}", "content-type": "application/json"}
    try:
        async with asyncio.timeout(QUIC_TIMEOUT):
            await quic_post(host, headers, body, ca_file)
    except (TimeoutError, OSError):
        async with asyncio.timeout(6):
            await tcp_post(host, headers, body, ca_file)
