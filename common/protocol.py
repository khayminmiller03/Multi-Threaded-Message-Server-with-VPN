"""Application protocol: JSON messages carried inside frames.

Message types
-------------
  C -> S   {"type": "login",    "username": str}
  S -> C   {"type": "login_ok", "username": str}
  S -> C   {"type": "error",    "reason": str}
  C -> S   {"type": "chat",     "text": str}
  S -> C   {"type": "chat",     "from": str, "text": str}
  C -> S   {"type": "dm",       "to": str, "text": str}
  S -> C   {"type": "dm",       "from": str, "to": str, "text": str}
  S -> C   {"type": "join",     "username": str}
  S -> C   {"type": "leave",    "username": str}
  C -> S   {"type": "quit"}
"""
import json
import threading

from common import framing
from common.framing import ConnectionClosed, FrameError

MAX_USERNAME = 32


class ProtocolError(Exception):
    """A frame decoded to something that is not a valid message."""


def encode(msg: dict) -> bytes:
    return json.dumps(msg, separators=(",", ":")).encode("utf-8")


def decode(data: bytes) -> dict:
    try:
        msg = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ProtocolError(f"malformed message: {e}") from e
    if not isinstance(msg, dict) or not isinstance(msg.get("type"), str):
        raise ProtocolError("message must be an object with a 'type' field")
    return msg


def valid_username(name) -> bool:
    return (isinstance(name, str) and 0 < len(name) <= MAX_USERNAME
            and name.isprintable() and " " not in name)


class Connection:
    """Message-level wrapper around a socket.

    The chat code only ever calls send_msg / recv_msg. In Phase 3 an encrypted
    Tunnel class with the same two methods replaces this one, and nothing in
    server.py or client.py has to change.

    send_msg takes a lock because several server threads may broadcast to the
    same client at once; without it their frames could interleave on the wire.
    """

    def __init__(self, sock):
        self.sock = sock
        self._send_lock = threading.Lock()

    def send_msg(self, msg: dict):
        data = encode(msg)
        with self._send_lock:
            framing.send_frame(self.sock, data)

    def recv_msg(self) -> dict:
        return decode(framing.recv_frame(self.sock))

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass
