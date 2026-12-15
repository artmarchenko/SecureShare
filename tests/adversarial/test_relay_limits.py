"""The relay must bound what one client can make it hold in memory.

Found in a pentest: an unpaired client's frames sat unread in websockets'
queue (2 MB frames, 16 deep, permessage-deflate turning a few KB on the wire
into MBs of RAM), so ~10 connections from one IP pushed the relay past its
256 MB container limit.
"""

from __future__ import annotations

import os
import struct
import time

import websocket


def _room() -> str:
    return "limits-" + os.urandom(6).hex()


def _connect(relay, room: str, **kwargs) -> websocket.WebSocket:
    ws = websocket.create_connection(relay.url, timeout=10, **kwargs)
    ws.send(room)
    return ws


def _close_code(ws: websocket.WebSocket) -> int | None:
    """Read up to the relay's close frame and return its status code."""
    try:
        while True:
            opcode, data = ws.recv_data(control_frame=True)
            if opcode == websocket.ABNF.OPCODE_CLOSE:
                return struct.unpack("!H", data[:2])[0] if len(data) >= 2 else None
    except (websocket.WebSocketConnectionClosedException, OSError):
        return None


def test_message_sent_before_the_peer_arrives_is_delivered(relay):
    """The sender's commit goes out before the receiver joins; it must arrive."""
    room = _room()
    first = _connect(relay, room)
    first.send_binary(b"commit-before-peer")
    time.sleep(0.2)                       # the relay reads and holds it meanwhile
    second = _connect(relay, room)
    assert second.recv() == b"commit-before-peer"
    second.send_binary(b"reply")
    assert first.recv() == b"reply"
    first.close()
    second.close()


def test_client_flooding_while_unpaired_is_disconnected(relay):
    ws = _connect(relay, _room())
    chunk = os.urandom(32 * 1024)
    try:
        for _ in range(4):                # 128 KB, twice the pre-pair budget
            ws.send_binary(chunk)
    except (websocket.WebSocketConnectionClosedException, OSError):
        pass
    assert _close_code(ws) == 4009
    ws.close()


def test_frame_over_the_limit_is_refused(relay):
    room = _room()
    first = _connect(relay, room)
    second = _connect(relay, room)
    try:
        first.send_binary(os.urandom(relay.relay_mod.MAX_FRAME_SIZE + 1))
    except (websocket.WebSocketConnectionClosedException, OSError):
        pass
    assert _close_code(first) == 1009     # message too big
    first.close()
    second.close()


def test_a_full_chunk_frame_still_fits(relay):
    """512 KB chunk + header + AEAD overhead must stay under the frame limit."""
    room = _room()
    first = _connect(relay, room)
    second = _connect(relay, room)
    frame = b"D" + os.urandom(4 + 1 + 512 * 1024 + 12 + 16)
    first.send_binary(frame)
    assert second.recv() == frame
    first.close()
    second.close()


def test_compression_is_not_negotiated(relay):
    ws = websocket.create_connection(
        relay.url, timeout=10,
        header=["Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits"],
    )
    headers = {k.lower(): v for k, v in (ws.getheaders() or {}).items()}
    assert "permessage-deflate" not in headers.get("sec-websocket-extensions", "")
    ws.close()
