import ctypes, hashlib, hmac, os, socket, struct, subprocess, sys, threading, time, uuid
from ctypes import wintypes
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HELLO, REPLY, DATA = 1, 2, 3
HDR = struct.Struct(">BIQ")                 
MAX = 120 * 10**9                       
KEEPALIVE_S = 10                            
CLIENTDEAD_S = 30                          
SERVERIDLE_S = 90                          
REKEY_S = 180                               
RECV_TIMEOUT = 1.0
MTU = 1380
ADAPTER_NAME = "ToyVPN"
RING_CAPACITY = 0x400000                    # 4 MiB Wintun ring buffer
ERROR_NO_MORE_ITEMS = 259

clients = {}
ip_list = {}
idx_list = {}
last_ts = {}
client_session = None

def pub_bytes(priv):
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
 
 
def mac(key, *parts):
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()
 
 
def derive(key, priv, peer_pub, cpub, spub):
    shared = priv.exchange(X25519PublicKey.from_public_bytes(peer_pub))
    okm = HKDF(hashes.SHA256(), 64, key, b"toytun v2" + cpub + spub).derive(shared)
    return okm[:32], okm[32:]               # (client->server key, server->client key)
 
 
def new_index():
    while True:
        i = struct.unpack(">I", os.urandom(4))[0]
        if i and i not in idx_list:
            return i

class ReplayWindow:
    def __init__(self, size=1024):
        self.size, self.max, self.bitmap = size, -1, 0
        self.mask = (1 << size) - 1
 
    def check(self, n):                     
        if n > self.max:
            return True
        diff = self.max - n
        return diff < self.size and not (self.bitmap >> diff) & 1
 
    def update(self, n):                    
        if n > self.max:
            self.bitmap = ((self.bitmap << (n - self.max)) | 1) & self.mask
            self.max = n
        else:
            self.bitmap |= 1 << (self.max - n)

class Session:
    def __init__(self, send_key, recv_key, my_index, peer_index, ip=None, addr=None):
        self.tx, self.rx = ChaCha20Poly1305(send_key), ChaCha20Poly1305(recv_key)
        self.my_index, self.peer_index = my_index, peer_index
        self.ip, self.addr = ip, addr
        self.counter = 0
        self.lock = threading.Lock()        
        self.window = ReplayWindow()        
        self.born = self.last_rx = self.last_tx = time.time()
 
    def seal(self, packet=b""):             
        with self.lock:
            n = self.counter
            self.counter += 1
        hdr = HDR.pack(DATA, self.peer_index, n)
        self.last_tx = time.time()
        return hdr + self.tx.encrypt(b"\0\0\0\0" + hdr[5:], packet, hdr)
 
    def open(self, msg):                    # caller already matched the index
        n = struct.unpack(">Q", msg[5:13])[0]
        if not self.window.check(n):
            return None
        try:
            packet = self.rx.decrypt(b"\0\0\0\0" + msg[5:13], msg[13:], msg[:13])
        except Exception:
            return None
        self.window.update(n)
        self.last_rx = time.time()
        return packet

def send(sock, data, addr):
    try:
        sock.sendto(data, addr)
    except OSError:
        pass

def client_handshake(sock, peer, key, my_ip):
    for _ in range(5):
        priv = X25519PrivateKey.generate()
        cpub = pub_bytes(priv)
        my_index = struct.unpack(">I", os.urandom(4))[0]
        body = struct.pack(">B32sIQ4s", HELLO, cpub, my_index, time.time_ns(), my_ip)
        send(sock, body + mac(key, body), peer)
        deadline = time.time() + 2
        while True:
            left = deadline - time.time()
            if left <= 0:
                break
            sock.settimeout(left)
            try:
                data, _ = sock.recvfrom(4096)
            except socket.timeout:
                break
            except OSError:                 
                time.sleep(0.2)
                continue
            if len(data) != 73 or data[0] != REPLY:
                continue
            _, spub, s_index, echo = struct.unpack(">B32sII", data[:41])
            if echo != my_index:
                continue
            if not hmac.compare_digest(data[41:], mac(key, data[:41], cpub)):
                continue
            try:
                c2s, s2c = derive(key, priv, spub, cpub, spub)
            except ValueError:
                continue
            sock.settimeout(RECV_TIMEOUT)
            return Session(c2s, s2c, my_index, s_index, addr=peer)
    sock.settimeout(RECV_TIMEOUT)
    return None

def server_handshake(data, addr):
    """Returns the REPLY bytes to send, or None to silently drop."""
    if len(data) != 81 or data[0] != HELLO:
        return None
    _, cpub, c_idx, ts, ip = struct.unpack(">B32sIQ4s", data[:49])
    key = clients.get(ip)
    if key is None:
        return None
    if not hmac.compare_digest(data[49:], mac(key, data[:49])):
        return None
    if abs(time.time_ns() - ts) > MAX or ts <= last_ts.get(ip, 0):
        return None                         
    priv = X25519PrivateKey.generate()
    spub = pub_bytes(priv)
    try:
        c2s, s2c = derive(key, priv, cpub, cpub, spub)
    except ValueError:
        return None                         
    last_ts[ip] = ts
    old = ip_list.pop(ip, None)               
    if old:
        idx_list.pop(old.my_index, None)
    s_idx = new_index()
    sess = Session(s2c, c2s, s_idx, c_idx, ip=ip, addr=addr)
    ip_list[ip] = sess
    idx_list[s_idx] = sess
    body = struct.pack(">B32sII", REPLY, spub, s_idx, c_idx)
    return body + mac(key, body, cpub)

class GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]
 
 
def make_guid(u):
    return GUID(u.time_low, u.time_mid, u.time_hi_version, (ctypes.c_ubyte * 8)(*u.bytes[8:]))
 
 
def run_netsh(*args):
    r = None
    for _ in range(10):                     # the adapter can take a moment to appear
        r = subprocess.run(["netsh", *args], capture_output=True, text=True)
        if r.returncode == 0:
            return
        time.sleep(0.5)
    sys.exit(f"netsh {' '.join(args)} failed:\n{r.stdout}{r.stderr}")

class Wintun:
    def __init__(self, dll_path, name, ip):
        d = self.dll = ctypes.WinDLL(dll_path, use_last_error=True)
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        self.kernel32.WaitForSingleObject.restype = wintypes.DWORD
 
        vp = ctypes.c_void_p
        d.WintunCreateAdapter.restype = vp
        d.WintunCreateAdapter.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(GUID)]
        d.WintunOpenAdapter.restype = vp
        d.WintunOpenAdapter.argtypes = [wintypes.LPCWSTR]
        d.WintunCloseAdapter.restype = None
        d.WintunCloseAdapter.argtypes = [vp]
        d.WintunStartSession.restype = vp
        d.WintunStartSession.argtypes = [vp, wintypes.DWORD]
        d.WintunEndSession.restype = None
        d.WintunEndSession.argtypes = [vp]
        d.WintunGetReadWaitEvent.restype = wintypes.HANDLE
        d.WintunGetReadWaitEvent.argtypes = [vp]
        d.WintunReceivePacket.restype = vp
        d.WintunReceivePacket.argtypes = [vp, ctypes.POINTER(wintypes.DWORD)]
        d.WintunReleaseReceivePacket.restype = None
        d.WintunReleaseReceivePacket.argtypes = [vp, vp]
        d.WintunAllocateSendPacket.restype = vp
        d.WintunAllocateSendPacket.argtypes = [vp, wintypes.DWORD]
        d.WintunSendPacket.restype = None
        d.WintunSendPacket.argtypes = [vp, vp]
 
        guid = make_guid(uuid.uuid5(uuid.NAMESPACE_DNS, "toyvpn.adapter." + name))
        self.adapter = d.WintunCreateAdapter(name, "ToyVPN", ctypes.byref(guid))
        if not self.adapter:
            self.adapter = d.WintunOpenAdapter(name)
        if not self.adapter:
            sys.exit(f"could not create the Wintun adapter (error {ctypes.get_last_error()}). "
                     "Are you running as Administrator?")
        self.session = d.WintunStartSession(self.adapter, RING_CAPACITY)
        if not self.session:
            sys.exit(f"WintunStartSession failed (error {ctypes.get_last_error()})")
        self.event = d.WintunGetReadWaitEvent(self.session)
 
        run_netsh("interface", "ip", "set", "address", f"name={name}", "source=static",
                  f"address={ip}", "mask=255.255.255.0")
        run_netsh("interface", "ipv4", "set", "subinterface", name, f"mtu={MTU}", "store=active")

    def read(self):
        """Returns one IP packet, or None if none arrived within 0.5 s."""
        size = wintypes.DWORD()
        ptr = self.dll.WintunReceivePacket(self.session, ctypes.byref(size))
        if ptr:
            data = ctypes.string_at(ptr, size.value)
            self.dll.WintunReleaseReceivePacket(self.session, ptr)
            return data
        err = ctypes.get_last_error()
        if err == ERROR_NO_MORE_ITEMS:
            self.kernel32.WaitForSingleObject(self.event, 500)
            return None
        raise OSError(f"WintunReceivePacket failed (error {err})")
 
    def write(self, packet):
        ptr = self.dll.WintunAllocateSendPacket(self.session, len(packet))
        if ptr:                             # NULL means the ring is full: drop the packet
            ctypes.memmove(ptr, packet, len(packet))
            self.dll.WintunSendPacket(self.session, ptr)
 
    def close(self):
        self.dll.WintunEndSession(self.session)
        self.dll.WintunCloseAdapter(self.adapter)

def adapter_reader(tun, sock, is_server, stop):
    """Thread: packets the OS sends into the adapter -> encrypt -> UDP."""
    while not stop.is_set():
        try:
            packet = tun.read()
        except OSError as e:
            print("adapter read error:", e)
            stop.set()
            return
        if not packet or len(packet) < 20 or packet[0] >> 4 != 4:
            continue
        s = ip_list.get(packet[16:20]) if is_server else client_session
        if s and s.addr:
            send(sock, s.seal(packet), s.addr)
 
 
def load_clients(path):
    for line in open(path):
        line = line.split("#")[0].strip()
        if line:
            ip, hexkey = line.split()
            key = bytes.fromhex(hexkey)
            if len(key) != 32:
                sys.exit(f"bad key length for {ip}")
            clients[socket.inet_aton(ip)] = key

def main():
    global client_session
    if len(sys.argv) < 4 or sys.argv[1] not in ("server", "client"):
        sys.exit(__doc__)
    if not ctypes.windll.shell32.IsUserAnAdmin():
        sys.exit("Run this from an Administrator terminal.")
 
    mode, tun_ip, remote = sys.argv[1:4]
    host, port = remote.rsplit(":", 1)
    port = int(port)
    server = mode == "server"
    my_ip = socket.inet_aton(tun_ip)
 
    dll_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wintun.dll")
    if not os.path.exists(dll_path):
        sys.exit("wintun.dll not found next to this script (download it from wintun.net)")
 
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(RECV_TIMEOUT)
    if server:
        if len(sys.argv) < 5:
            sys.exit("server mode needs a clients file")
        load_clients(sys.argv[4])
        sock.bind((host, port))
    else:
        key = bytes.fromhex(os.environ["TUNNEL_KEY"])
        peer = (host, port)
 
    tun = Wintun(dll_path, ADAPTER_NAME, tun_ip)
    stop = threading.Event()
    reader = threading.Thread(target=adapter_reader, args=(tun, sock, server, stop), daemon=True)
    reader.start()
    print(f"{mode} running on {tun_ip}. Ctrl+C to stop.")
 
    try:
        while not stop.is_set():
            now = time.time()
 
            # client: (re)handshake when needed
            if not server and (client_session is None
                               or now - client_session.last_rx > CLIENTDEAD_S
                               or now - client_session.born > REKEY_S):
                new = client_handshake(sock, peer, key, my_ip)
                if new:
                    client_session = new
                    print("handshake complete")
                elif client_session is None:
                    continue
 
            # keepalives and idle expiry
            for s in (list(ip_list.values()) if server else [client_session]):
                if server and now - s.last_rx > SERVERIDLE_S:
                    ip_list.pop(s.ip, None)
                    idx_list.pop(s.my_index, None)
                    continue
                if now - s.last_tx > KEEPALIVE_S and s.addr:
                    send(sock, s.seal(), s.addr)
 
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:                 
                continue
 
            kind = data[:1]
            if server and kind == bytes([HELLO]):
                reply = server_handshake(data, addr)
                if reply:
                    send(sock, reply, addr)
                    print("session established with", addr)
            elif kind == bytes([DATA]) and len(data) >= HDR.size + 16:
                idx = struct.unpack(">I", data[1:5])[0]
                if server:
                    s = idx_list.get(idx)
                else:
                    cs = client_session
                    s = cs if cs and cs.my_index == idx else None
                if s:
                    packet = s.open(data)
                    if packet is not None:
                        if server:
                            s.addr = addr   
                        if packet:
                            if server and (len(packet) < 20 or packet[0] >> 4 != 4
                                           or packet[12:16] != s.ip):
                                continue    
                            tun.write(packet)
    except KeyboardInterrupt:
        print("\nshutting down...")
    finally:
        stop.set()
        reader.join(timeout=2)
        tun.close()
 
 
if __name__ == "__main__":
    main()