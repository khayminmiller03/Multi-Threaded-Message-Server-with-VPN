"""Chat functional tests: starts the server and drives it with scripted clients.

Run from the repo root:  py -m tests.test_chat
"""
import subprocess
import sys
import time
from socket import *

from common import framing
from common.protocol import Connection

# Server's address and port number (separate port so a running server isn't hit)
serverName = '127.0.0.1'
serverPort = 12099


def open_socket(timeoutSeconds):
    # Create socket and initiate the TCP 3-way handshake
    clientSocket = socket(AF_INET, SOCK_STREAM)
    clientSocket.settimeout(timeoutSeconds)
    try:
        clientSocket.connect((serverName, serverPort))
    except OSError:
        clientSocket.close()
        raise
    return clientSocket


def connect(name=None, others=()):
    # Log in as `name`; every client in `others` must be told about the join
    conn = Connection(open_socket(3))
    if name:
        conn.send_msg({"type": "login", "username": name})
        assert conn.recv_msg() == {"type": "login_ok", "username": name}
        expect_all(others, {"type": "join", "username": name})
    return conn


def expect_all(conns, msg):
    for c in conns:
        got = c.recv_msg()
        assert got == msg, f"expected {msg}, got {got}"


def wait_for_server():
    for _ in range(50):
        try:
            open_socket(0.2).close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("server did not start")


def main():
    server = subprocess.Popen([sys.executable, "server.py", "--port", str(serverPort)],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_for_server()

        # Join notifications go to everyone already connected (not the joiner).
        alice = connect("alice")
        bob = connect("bob", others=[alice])
        carol = connect("carol", others=[alice, bob])
        print("ok  join notifications")

        # Group chat reaches everyone (including the sender).
        alice.send_msg({"type": "chat", "text": "hello all"})
        expect_all([alice, bob, carol], {"type": "chat", "from": "alice", "text": "hello all"})
        print("ok  group chat broadcast")

        # /msg reaches only the named user (plus an echo to the sender).
        alice.send_msg({"type": "dm", "to": "bob", "text": "secret"})
        dm = {"type": "dm", "from": "alice", "to": "bob", "text": "secret"}
        expect_all([bob, alice], dm)
        # If carol had received the DM it would arrive before this marker.
        bob.send_msg({"type": "chat", "text": "marker"})
        expect_all([carol, alice, bob], {"type": "chat", "from": "bob", "text": "marker"})
        print("ok  private message delivered to recipient only")

        # /msg to a user that doesn't exist, and a malformed dm, return errors.
        alice.send_msg({"type": "dm", "to": "nobody", "text": "hi"})
        err = alice.recv_msg()
        assert err["type"] == "error" and "nobody" in err["reason"], err
        alice.send_msg({"type": "dm", "to": "bob"})
        assert alice.recv_msg()["type"] == "error"
        print("ok  private message errors")

        # Duplicate username rejected, then a fresh name accepted.
        dup = Connection(open_socket(3))
        dup.send_msg({"type": "login", "username": "bob"})
        assert dup.recv_msg()["type"] == "error"
        dup.send_msg({"type": "login", "username": "bob2"})
        assert dup.recv_msg()["type"] == "login_ok"
        expect_all([alice, bob, carol], {"type": "join", "username": "bob2"})
        print("ok  duplicate username rejected")

        # Malformed JSON inside a valid frame -> error, connection survives.
        framing.send_frame(bob.sock, b"{not json")
        assert bob.recv_msg()["type"] == "error"
        bob.send_msg({"type": "bogus"})
        assert bob.recv_msg()["type"] == "error"
        print("ok  malformed messages rejected without disconnect")

        # Abrupt disconnect: carol's socket dies without a quit message.
        carol.sock.close()
        expect_all([alice, bob, dup], {"type": "leave", "username": "carol"})
        late = connect("carol", others=[alice, bob, dup])   # name is free again
        bob.send_msg({"type": "chat", "text": "still here"})
        expect_all([alice, bob, dup, late], {"type": "chat", "from": "bob", "text": "still here"})
        print("ok  abrupt disconnect: leave notice sent, server keeps working")

        # Clean quit also notifies everyone.
        dup.send_msg({"type": "quit"})
        expect_all([alice, bob, late], {"type": "leave", "username": "bob2"})
        print("ok  leave notification on quit")

        # Message split across many tiny TCP writes still reassembles.
        payload = b'{"type":"chat","text":"fragmented"}'
        raw = framing.HEADER.pack(len(payload)) + payload
        for i in range(len(raw)):
            alice.sock.sendall(raw[i:i + 1])
        expect_all([alice, bob], {"type": "chat", "from": "alice", "text": "fragmented"})
        print("ok  fragmented frame reassembled")

        print("\nAll chat checks passed.")
    finally:
        server.terminate()
        server.wait()


if __name__ == "__main__":
    main()
