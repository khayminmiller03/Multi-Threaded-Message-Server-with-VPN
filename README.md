# Multi-Threaded-Message-Server-with-VPN

Multi-threaded TCP chat server with private messaging, running over a custom
encrypted tunnel (X25519 key exchange + ChaCha20-Poly1305).

**Status:** Chat features complete (group chat, `/msg` private messages,
join/leave notifications) over TLS-protected TCP. Encrypted tunnel working on
Windows (Wintun adapter).

## Running

```
py server.py                          # listens on port 12000, logs to log.txt
py client.py --username alice         # in another terminal (one per user)
```

The server and client use TLS, so `server.crt` and `server.key` must exist
(see [Running over the VPN](#running-over-the-vpn-windows), step 1). To run
the chat without the VPN on one machine, `py gencert.py` is all that is needed.

Client commands:

| Input | Effect |
|---|---|
| any text | send to everyone |
| `/msg <user> <text>` | private message to one user (error if they don't exist) |
| `/quit` or `end` | leave |

## Running over the VPN (Windows)

The tunnel needs two endpoints: a server machine and one or more client
machines (two PCs, or a PC and Windows Sandbox). Run the tunnel commands from
an **Administrator** terminal.

**Requirements:** Python 3 with `cryptography` (`pip install cryptography`),
and `wintun.dll` from [wintun.net](https://www.wintun.net) (use the build that
matches your Python's bitness, usually `amd64`) placed next to `tunnel.py`.

1. **Make the TLS certificate** (server machine). `py gencert.py` creates
   `server.crt` and `server.key`. The certificate must list `10.9.0.1`, the
   tunnel address, otherwise clients reject it with an "IP address mismatch"
   error. Copy `server.crt` to each client. Never copy `server.key`.

2. **Make the client keys** (server machine). Each client has its own key,
   tied to its tunnel IP:
   ```
   py -c "import os;[print(f'10.9.0.{n}', os.urandom(32).hex()) for n in (2,3,4)]" > clients.txt
   ```
   Give each client only its own key. Keep `clients.txt` out of git.

3. **Open the firewall** (server machine, Administrator). Windows blocks
   inbound UDP, ping and the chat port by default:
   ```
   netsh advfirewall firewall add rule name="ToyVPN UDP" dir=in action=allow protocol=UDP localport=5555
   netsh advfirewall firewall add rule name="ToyVPN ICMP" dir=in action=allow protocol=icmpv4:8,any
   netsh advfirewall firewall add rule name="ToyVPN chat" dir=in action=allow protocol=TCP localport=12000 remoteip=10.9.0.0/24
   ```
   If the server is behind a router, forward UDP 5555 to it.

4. **Start the tunnel server** (server machine, Administrator):
   ```
   py tunnel.py server 10.9.0.1 0.0.0.0:5555 clients.txt
   ```

5. **Start the tunnel client** (client machine, Administrator). Use the key
   from that client's line in `clients.txt`, and the server's real IP address
   (`ipconfig` on the server):
   ```
   set TUNNEL_KEY=<that client's key>
   py tunnel.py client 10.9.0.2 <server real IP>:5555
   ```
   The client prints `handshake complete`; the server prints
   `session established with ...`. Use `10.9.0.3`, `10.9.0.4`, ... and the
   matching keys for additional clients.

6. **Run the chat through the tunnel.** On the server machine run
   `py server.py`. On each client, connect to the tunnel address:
   ```
   py client.py --host 10.9.0.1 --username alice
   ```

Notes:
- Only the `10.9.0.0/24` tunnel subnet is routed through the VPN, not all
  internet traffic.
- Client and server clocks must be within 2 minutes (handshakes are
  timestamped to block replays).
- Clients re-handshake automatically after a server restart (within about
  30 seconds) and rekey every 3 minutes.

## Verifying the VPN

1. **Adapters:** `ipconfig` on each machine lists a **ToyVPN** adapter
   (`10.9.0.1` on the server, `10.9.0.x` on each client).
2. **Ping:** from a client, `ping 10.9.0.1` gets replies. If it times out
   while the handshake succeeded, check the firewall rules and the clocks.
3. **Chat uses the tunnel:** the chat server log shows
   `alice logged in from 10.9.0.2`, not `127.0.0.1`.
4. **Traffic is encrypted:** in Wireshark, capture on the real network adapter
   (for Windows Sandbox, `vEthernet (Default Switch)`) with the filter
   `udp.port == 5555`. The payloads are random bytes. A capture on the
   **ToyVPN** adapter shows the same traffic as readable ICMP/TCP. Readable on
   ToyVPN and unreadable on the real adapter shows the tunnel is encrypting.
5. **Negative tests:**
   - A client started with a wrong `TUNNEL_KEY` never prints
     `handshake complete`, and the server prints nothing for it.
   - Restarting the tunnel server while a client runs: the client
     re-handshakes and ping resumes.
   - Connecting a chat client with a `server.crt` that does not match the
     server fails with a certificate verification error.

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
| `tunnel.py` | Windows VPN tunnel: Wintun adapter, X25519 handshake, ChaCha20-Poly1305, replay protection, per-client keys |
| `gencert.py` | Generates the self-signed TLS certificate and key |
| `tests/` | Scripted functional tests |

The tunnel works at the IP layer, so the chat code does not need to know about
it: clients simply connect to the tunnel address (`10.9.0.1`) instead of the
server's real address.