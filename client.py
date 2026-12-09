"""Chat client

Usage:  py client.py [--host localhost] [--port 12000] [--username alice]
Commands:  /msg <user> <text>   private message
           /quit or end        leave
"""
from socket import *
import argparse
import os
import sys
import threading
import ssl

from common.protocol import Connection, ConnectionClosed, FrameError, ProtocolError

# Server's address and port number. can be overridden with --host / --port
serverName = 'localhost'  # hostname or IP address
serverPort = 12000


def login(conn, username):
    # Keep asking until the server accepts a username
    while True:
        if not username:
            username = input("Username: ").strip()
        conn.send_msg({"type": "login", "username": username})
        reply = conn.recv_msg()
        if reply["type"] == "login_ok":
            return reply["username"]
        print(f"Login failed: {reply.get('reason')}")
        username = None


def display(msg):
    msgType = msg["type"]
    if msgType == "chat":
        print(f"[{msg.get('from')}] {msg.get('text')}")
    elif msgType == "dm":
        if msg.get("from") == name:
            print(f"[DM to {msg.get('to')}] {msg.get('text')}")
        else:
            print(f"[DM from {msg.get('from')}] {msg.get('text')}")
    elif msgType == "join":
        print(f"* {msg.get('username')} joined the chat")
    elif msgType == "leave":
        print(f"* {msg.get('username')} left the chat")
    elif msgType == "error":
        print(f"* error: {msg.get('reason')}")
    else:
        print(f"* {msg}")


def receive_loop(conn):
    # Runs in its own thread, print server messages as they arrive
    try:
        while True:
            display(conn.recv_msg())
    except (ConnectionClosed, FrameError, ProtocolError):
        print("* disconnected from server")
    os._exit(0)


parser = argparse.ArgumentParser(description="Chat client")
parser.add_argument("--host", default=serverName)
parser.add_argument("--port", type=int, default=serverPort)
parser.add_argument("--username")
parser.add_argument("--cafile", default="server.crt")
args = parser.parse_args()
serverName, serverPort = args.host, args.port

# Create socket
clientSocket = socket(AF_INET, SOCK_STREAM)

# Initiate 3-way handshake
# When successful, a TCP connection is established
try:
    context = ssl.create_default_context(cafile=args.cafile)
    clientSocket = socket(AF_INET, SOCK_STREAM)
    clientSocket.connect((serverName, serverPort))
    clientSocket = context.wrap_socket(clientSocket, server_hostname=serverName)
    print(f"* secure connection: {clientSocket.version()}, {clientSocket.cipher()[0]}")
except (ssl.SSLError, OSError) as e:
    print(f"* could not establish a secure connection: {e}")
    sys.exit(1)
conn = Connection(clientSocket)

try:
    name = login(conn, args.username)
except (ConnectionClosed, EOFError, KeyboardInterrupt) as e:
    print(f"* login failed: {type(e).__name__}: {e}")
    conn.close()
    sys.exit(0)
print(f"Logged in as {name}. Type messages, /msg <user> <text> to DM, /quit or end to leave.")

threading.Thread(target=receive_loop, args=(conn,), daemon=True).start()

try:
    while True:
        # Get user input
        sentence = input()
        if not sentence.strip():
            continue

        # If client typed 'end' or '/quit', stop
        if sentence.strip().lower() in ('end', '/quit'):
            conn.send_msg({"type": "quit"})
            break

        if sentence.startswith("/"):
            parts = sentence.split(maxsplit=2)
            cmd = parts[0].lower()
            if cmd == "/msg":
                # Private message: /msg <username> <text>
                if len(parts) < 3:
                    print("* usage: /msg <username> <message>")
                else:
                    conn.send_msg({"type": "dm", "to": parts[1], "text": parts[2]})
            else:
                print(f"* unknown command {cmd}")
            continue

        # Send message
        conn.send_msg({"type": "chat", "text": sentence})
except (ConnectionClosed, FrameError, ProtocolError, OSError):
    pass
except ConnectionClosed:
    print("* disconnected from server")
except OSError:
    print("* connection lost")
finally:
    conn.close()
