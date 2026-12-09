"""Multi-threaded chat server

Usage:  py server.py [--port 12000]
"""
from socket import *
import argparse
import logging
import signal
import sys
import threading
import ssl                     

from common.protocol import (Connection, ConnectionClosed, FrameError,
                             ProtocolError, valid_username)

# Set port number (can be overridden with --port)
serverPort = 12000

logFile = 'log.txt'
certFile = 'server.crt'
keyFile = 'server.key'

# Shared table of connected users
clients = {}
clientsLock = threading.Lock()


def register(username, conn):
    with clientsLock:
        if username in clients:
            return False
        clients[username] = conn
        return True


def unregister(username):
    with clientsLock:
        clients.pop(username, None)


def broadcast(msg, exclude=None):
    with clientsLock:
        targets = [c for name, c in clients.items() if name != exclude]
    for conn in targets:
        try:
            conn.send_msg(msg)
        except ConnectionClosed:
            pass


def send_private(sender, senderConn, to, text):
    # Deliver a direct message to one user only
    with clientsLock:
        targetConn = clients.get(to)
    if targetConn is None:
        senderConn.send_msg({"type": "error", "reason": f"no such user '{to}'"})
        return
    dm = {"type": "dm", "from": sender, "to": to, "text": text}
    try:
        targetConn.send_msg(dm)
    except ConnectionClosed:
        senderConn.send_msg({"type": "error", "reason": f"could not deliver to '{to}'"})
        return
    if targetConn is not senderConn:
        senderConn.send_msg(dm)  # echo back so the sender sees it was delivered


def login(conn):
    while True:
        msg = conn.recv_msg()
        if msg["type"] != "login":
            conn.send_msg({"type": "error", "reason": "must log in first"})
            continue
        name = msg.get("username")
        if not valid_username(name):
            conn.send_msg({"type": "error",
                           "reason": "invalid username (1-32 chars, no spaces)"})
        elif not register(name, conn):
            conn.send_msg({"type": "error", "reason": f"username '{name}' is taken"})
        else:
            conn.send_msg({"type": "login_ok", "username": name})
            return name


def handle_client(connectionSocket, addr):
    # Runs in its own thread, one per connected client
        #Tunnel Wrapper
    try: 
        connectionSocket.settimeout(10)
        tlsSocket = tlsContext.wrap_socket(connectionSocket, server_side=True)
        tlsSocket.settimeout(None)
        logging.info("TLS established with %s:%d - %s, cipher %s", *addr,
             tlsSocket.version(), tlsSocket.cipher()[0])
    except (ssl.SSLError, OSError) as e:
        logging.warning("TLS handshake failed from %s:%d: %s", *addr, e)
        connectionSocket.close()
        return
    
    conn = Connection(tlsSocket)
    username = None
    try:
        logging.info("connection from %s:%d", *addr)

        username = login(conn)
        logging.info("%s logged in from %s:%d", username, *addr)
        # Tell everyone else that a new user joined
        broadcast({"type": "join", "username": username}, exclude=username)

        while True:
            # Receive client's message
            try:
                msg = conn.recv_msg()
            except ProtocolError as e:
                conn.send_msg({"type": "error", "reason": str(e)})
                continue

            msgType = msg["type"]
            if msgType == "chat":
                text = msg.get("text")
                if not isinstance(text, str) or not text:
                    conn.send_msg({"type": "error", "reason": "chat needs non-empty 'text'"})
                    continue
                logging.info("[%s] %s", username, text)
                broadcast({"type": "chat", "from": username, "text": text})
            elif msgType == "dm":
                to, text = msg.get("to"), msg.get("text")
                if not isinstance(to, str) or not isinstance(text, str) or not text:
                    conn.send_msg({"type": "error", "reason": "dm needs 'to' and non-empty 'text'"})
                    continue
                logging.info("[%s -> %s] %s", username, to, text)
                send_private(username, conn, to, text)
            # see if client ended session
            elif msgType == "quit":
                break
            else:
                conn.send_msg({"type": "error", "reason": f"unknown message type '{msgType}'"})
    except Exception as e:                      # was: except (ssl.SSLError, OSError) as e:
        logging.warning("TLS handshake failed from %s:%d: %r", *addr, e)
        connectionSocket.close()
        return
    except ConnectionClosed:
        pass
    except (FrameError, ProtocolError) as e:
        logging.warning("dropping %s: %s", username or addr, e)
    except (FrameError, ProtocolError) as e:
        logging.warning("dropping %s: %s", username or addr, e)
    except OSError as e:
        logging.warning("connection error with %s: %s", username or addr, e)
    finally:
        if username:
            unregister(username)
            logging.info("%s disconnected", username)
            broadcast({"type": "leave", "username": username})
        conn.close()


def handle_sigint(signum, frame):
    global running
    running = False
    print("\nCTRL+C received, shutting down...")


parser = argparse.ArgumentParser(description="Multi-threaded chat server")
parser.add_argument("--port", type=int, default=serverPort)
serverPort = parser.parse_args().port

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[logging.StreamHandler(sys.stdout),
              logging.FileHandler(logFile, encoding="utf-8")],
)

tlsContext = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tlsContext.minimum_version = ssl.TLSVersion.TLSv1_2
tlsContext.load_cert_chain(certFile, keyFile)

serverSocket = socket(AF_INET, SOCK_STREAM)
serverSocket.setsockopt(SOL_SOCKET, SO_REUSEADDR, 1)

serverSocket.bind(('', serverPort))
serverSocket.listen(128)
serverSocket.settimeout(0.5)

running = True
signal.signal(signal.SIGINT, handle_sigint)

print('The server is ready to receive... (Ctrl+C to stop)')
logging.info("Server listening on port %d", serverPort)

try:
    while running:
        # Welcome and create new dedicated socket for each client
        try:
            connectionSocket, addr = serverSocket.accept()
        except timeout:
            continue
        except OSError:
            break  # socket closed while blocking
        connectionSocket.settimeout(None)
        threading.Thread(target=handle_client, args=(connectionSocket, addr),
                         daemon=True).start()
finally:
    serverSocket.close()
    with clientsLock:
        remaining = list(clients.values())
    for conn in remaining:
        conn.close()
