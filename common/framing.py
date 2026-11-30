"""Length-prefixed framing over a TCP stream.

TCP is a byte stream, not a sequence of messages: one recv() may return half
a message or two messages glued together. Every frame on the wire is

    [4-byte big-endian payload length][payload]

so the receiver always knows exactly how many bytes belong to one message.
"""
import struct

HEADER = struct.Struct("!I")
MAX_FRAME = 1024 * 1024


class ConnectionClosed(Exception):
    """The peer closed the connection (cleanly or not)."""


class FrameError(Exception):
    """The peer sent a frame that violates the format."""


def recv_exact(sock, n):
    """Read exactly n bytes, looping because recv() may return fewer."""
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except (ConnectionResetError, ConnectionAbortedError, OSError) as e:
            raise ConnectionClosed(str(e)) from e
        if not chunk:
            raise ConnectionClosed("peer closed connection")
        buf.extend(chunk)
    return bytes(buf)


def send_frame(sock, payload: bytes):
    if len(payload) > MAX_FRAME:
        raise FrameError(f"frame too large ({len(payload)} bytes)")
    try:
        sock.sendall(HEADER.pack(len(payload)) + payload)
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, OSError) as e:
        raise ConnectionClosed(str(e)) from e


def recv_frame(sock) -> bytes:
    (length,) = HEADER.unpack(recv_exact(sock, HEADER.size))
    if length > MAX_FRAME:
        raise FrameError(f"frame too large ({length} bytes)")
    return recv_exact(sock, length)
