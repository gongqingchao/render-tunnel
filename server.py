"""Render Web Service: High-throughput HTTP-CONNECT-over-WebSocket proxy server.
Pure Python stdlib. Reads PORT (default 10000) and WSS_AUTH_TOKEN from env."""
import socket
import struct
import threading
import base64
import hashlib
import os
import time

AUTH_TOKEN = os.environ.get("WSS_AUTH_TOKEN", "15U_tNULdMT3KGsnG6_zKnFLYjN6Ly5K")
PORT = int(os.environ.get("PORT", "10000"))
LISTEN_ADDR = ("0.0.0.0", PORT)


def set_tcp_opts(s):
    try:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    except Exception:
        pass


def safe_close(s):
    try:
        s.shutdown(socket.SHUT_RDWR)
    except Exception:
        pass
    try:
        s.close()
    except Exception:
        pass


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("EOF")
        buf.extend(chunk)
    return bytes(buf)


def xor_mask(data, key):
    n = len(data)
    if n == 0:
        return b""
    rep = (key * (n // 4 + 1))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(rep, "big")).to_bytes(n, "big")


def encode_frame(data, opcode=0x2, mask=False):
    n = len(data)
    b0 = 0x80 | (opcode & 0x0F)
    mb = 0x80 if mask else 0
    if n <= 125:
        hdr = bytes([b0, mb | n])
    elif n <= 65535:
        hdr = bytes([b0, mb | 126]) + struct.pack("!H", n)
    else:
        hdr = bytes([b0, mb | 127]) + struct.pack("!Q", n)
    if mask:
        k = os.urandom(4)
        return hdr + k + xor_mask(data, k)
    return hdr + data


def read_frame(sock):
    frags = bytearray()
    msg_op = None
    while True:
        h = recv_exact(sock, 2)
        fin = h[0] & 0x80
        op = h[0] & 0x0F
        masked = h[1] & 0x80
        ln = h[1] & 0x7F
        if ln == 126:
            ln = struct.unpack("!H", recv_exact(sock, 2))[0]
        elif ln == 127:
            ln = struct.unpack("!Q", recv_exact(sock, 8))[0]
        if ln > 32 * 1024 * 1024:
            raise ConnectionError("frame too big")
        key = recv_exact(sock, 4) if masked else None
        data = recv_exact(sock, ln) if ln else b""
        if key and data:
            data = xor_mask(data, key)
        if op == 0x8:
            return 0x8, b""
        if op == 0x9:
            return 0x9, data
        if op == 0xA:
            continue
        if op in (1, 2):
            msg_op = op
            frags.extend(data)
        elif op == 0 and msg_op is not None:
            frags.extend(data)
        else:
            raise ConnectionError("bad op")
        if fin:
            return msg_op, bytes(frags)


class Writer:
    def __init__(self, sock):
        self.sock = sock
        self.lock = threading.Lock()

    def send(self, data, op=0x2):
        fr = encode_frame(data, op, False)
        with self.lock:
            self.sock.sendall(fr)


def handle_client(c):
    target = None
    try:
        set_tcp_opts(c)
        c.settimeout(20)
        req = bytearray()
        while b"\r\n\r\n" not in req:
            chunk = c.recv(4096)
            if not chunk:
                safe_close(c)
                return
            req.extend(chunk)
            if len(req) > 32768:
                safe_close(c)
                return
        hdrs = {}
        lines = bytes(req).split(b"\r\n")
        for l in lines[1:]:
            if b":" in l:
                k, v = l.split(b":", 1)
                hdrs[k.decode("latin1").strip().lower()] = v.decode("latin1").strip()
        # Render health check path (unauthenticated)
        if lines[0].startswith(b"GET /healthz"):
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            safe_close(c)
            return
        if hdrs.get("x-auth-token") != AUTH_TOKEN:
            c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            safe_close(c)
            return
        tgt = hdrs.get("x-target", "")
        sec_key = hdrs.get("sec-websocket-key", "")
        if ":" not in tgt or not sec_key:
            c.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            safe_close(c)
            return
        host, ps = tgt.rsplit(":", 1)
        port = int(ps)
        infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        last_err = None
        for fam, st, pr, _, sa in infos:
            try:
                target = socket.socket(fam, st, pr)
                target.settimeout(12)
                target.connect(sa)
                break
            except Exception as e:
                safe_close(target)
                target = None
                last_err = e
        if target is None:
            raise last_err or ConnectionError("upstream failed")
        set_tcp_opts(target)
        target.settimeout(None)
        c.settimeout(None)

        accept = base64.b64encode(hashlib.sha1(sec_key.encode() + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest()).decode()
        c.sendall((
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        ).encode())

        writer = Writer(c)
        stop = threading.Event()

        def ws_to_tcp():
            try:
                while not stop.is_set():
                    op, data = read_frame(c)
                    if op == 0x8:
                        break
                    if op == 0x9:
                        writer.send(data, 0xA)
                        continue
                    if data:
                        target.sendall(data)
            except Exception:
                pass
            finally:
                stop.set()
                try:
                    target.shutdown(socket.SHUT_WR)
                except Exception:
                    pass

        t = threading.Thread(target=ws_to_tcp, daemon=True)
        t.start()
        try:
            while not stop.is_set():
                data = target.recv(131072)
                if not data:
                    break
                writer.send(data, 0x2)
        except Exception:
            pass
        finally:
            try:
                writer.send(b"", 0x8)
            except Exception:
                pass
            t.join(timeout=3)
            safe_close(c)
            safe_close(target)
    except Exception:
        safe_close(c)
        if target is not None:
            safe_close(target)


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(LISTEN_ADDR)
    srv.listen(512)
    print(f"Render WSS proxy listening on {LISTEN_ADDR}", flush=True)
    while True:
        try:
            c, _ = srv.accept()
            threading.Thread(target=handle_client, args=(c,), daemon=True).start()
        except Exception:
            time.sleep(0.05)


if __name__ == "__main__":
    main()
