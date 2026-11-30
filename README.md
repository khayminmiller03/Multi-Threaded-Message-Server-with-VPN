# Multi-Threaded-Message-Server-with-VPN

Multi-threaded TCP chat server with private messaging, running over a custom
encrypted tunnel (X25519 key exchange + AES-GCM).

**Status:** Chat features complete (group chat, `/msg` private messages,
join/leave notifications) over plain TCP. Encrypted tunnel in progress.

## Running

```
py server.py                          # listens on port 12000, logs to log.txt
py client.py --username alice         # in another terminal (one per user)
```

Client commands:

| Input | Effect |
|---|---|
| any text | send to everyone |
| `/msg <user> <text>` | private message to one user (error if they don't exist) |
| `/quit` or `end` | leave |

## Tests

```
py -m tests.test_chat
```

## Layout

| File | Purpose |
|---|---|
| `common/framing.py` | 4-byte length-prefixed frames over the TCP stream |
| `common/protocol.py` | JSON message types and the `Connection` wrapper (`send_msg` / `recv_msg`) |
| `server.py` | Accept loop, one handler thread per client, lock-protected user table |
| `client.py` | Input thread + receiver thread |
| `tests/` | Scripted functional tests |

The encrypted tunnel (Phase 3) will be a drop-in replacement for `Connection`
with the same `send_msg` / `recv_msg` interface.
