"""Engine.IO client (protocol versions 3 and 4) over long polling or WebSocket. Standard library only."""

import base64
import http.client
import json
import os
import queue
import socket
import ssl
import struct
import threading
import time
from urllib.parse import urlencode, urlsplit

MAX_MESSAGE = 4 * 1024 * 1024


class EngineError(Exception):
    pass


def _context(insecure):
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _utf16_len(text):
    return len(text.encode("utf-16-le")) // 2


def encode_v3(packets):
    return "".join(f"{_utf16_len(p)}:{p}" for p in packets)


def decode_v3(text):
    """'<length>:<packet>' repeated; the length counts UTF-16 units, as JavaScript does."""
    out, pos = [], 0
    while pos < len(text):
        colon = text.find(":", pos)
        if colon < 0 or not text[pos:colon].isdigit():
            raise EngineError("unexpected answer from the server")
        want, pos = int(text[pos:colon]), colon + 1
        end, units = pos, 0
        while end < len(text) and units < want:
            units += 2 if ord(text[end]) > 0xFFFF else 1
            end += 1
        out.append(text[pos:end])
        pos = end
    return out


class WebSocket:
    """A minimal RFC 6455 client: text frames, ping/pong, close."""

    def __init__(self, url, headers, timeout, insecure):
        parts = urlsplit(url)
        secure = parts.scheme in ("https", "wss")
        port = parts.port or (443 if secure else 80)
        raw = socket.create_connection((parts.hostname, port), timeout=timeout)
        self.sock = _context(insecure).wrap_socket(raw, server_hostname=parts.hostname) if secure else raw
        key = base64.b64encode(os.urandom(16)).decode()
        target = parts.path + ("?" + parts.query if parts.query else "")
        lines = [f"GET {target} HTTP/1.1", f"Host: {parts.netloc}", "Upgrade: websocket", "Connection: Upgrade",
                 f"Sec-WebSocket-Key: {key}", "Sec-WebSocket-Version: 13"]
        lines += [f"{name}: {value}" for name, value in headers.items() if name.lower() != "host"]
        self.sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace"))
        self.buffer = b""
        head = self._until(b"\r\n\r\n").decode("latin-1")
        self.status = int(head.split(" ", 2)[1]) if head.startswith("HTTP/") else 0
        self.response_headers = {}
        for line in head.split("\r\n")[1:]:
            name, _, value = line.partition(":")
            self.response_headers[name.strip().lower()] = value.strip()
        if self.status != 101:
            body = self.buffer[:300].decode("utf-8", "replace")
            self.close()
            raise EngineError(f"WebSocket refused: HTTP {self.status} {body}".strip())

    def _fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise EngineError("connection closed by the server")
        self.buffer += chunk

    def _until(self, mark):
        while mark not in self.buffer:
            self._fill()
            if len(self.buffer) > 65536:
                raise EngineError("answer too large")
        head, self.buffer = self.buffer.split(mark, 1)
        return head

    def _take(self, count):
        while len(self.buffer) < count:
            self._fill()
        data, self.buffer = self.buffer[:count], self.buffer[count:]
        return data

    def send(self, text, opcode=1):
        data = text.encode("utf-8") if isinstance(text, str) else text
        mask = os.urandom(4)
        head = bytes([0x80 | opcode])
        if len(data) < 126:
            head += bytes([0x80 | len(data)])
        elif len(data) < 65536:
            head += bytes([0x80 | 126]) + struct.pack(">H", len(data))
        else:
            head += bytes([0x80 | 127]) + struct.pack(">Q", len(data))
        self.sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def recv(self, timeout):
        """One text message, or None when nothing arrived in time."""
        deadline = time.monotonic() + timeout
        message = b""
        while True:
            self.sock.settimeout(max(0.05, deadline - time.monotonic()))
            try:
                first, second = self._take(2)
                length = second & 0x7F
                if length == 126:
                    length = struct.unpack(">H", self._take(2))[0]
                elif length == 127:
                    length = struct.unpack(">Q", self._take(8))[0]
                if length > MAX_MESSAGE:
                    raise EngineError("message too large")
                payload = self._take(length)
            except (socket.timeout, TimeoutError):
                return None
            except OSError as exc:
                raise EngineError(f"connection lost: {exc}")
            opcode = first & 0x0F
            if opcode == 8:
                raise EngineError("connection closed by the server")
            if opcode == 9:
                self.send(payload, opcode=10)
                continue
            if opcode in (0, 1, 2):
                message += payload
                if first & 0x80:
                    if opcode == 2 and not message[:1].isdigit():
                        return "b"              # a binary attachment: noted, not decoded
                    return message.decode("utf-8", "replace")

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class Engine:
    """One Engine.IO session. `recv` returns Engine.IO packets as text ('4...' is a Socket.IO message)."""

    def __init__(self, url, path="/socket.io/", headers=None, query=None, transport="auto", timeout=10.0,
                 insecure=False, proxy=None):
        self.base = urlsplit(url if "://" in url else "https://" + url)
        self.path = path if path.endswith("/") else path + "/"
        self.headers = dict(headers or {})
        self.query = dict(query or {})
        self.timeout, self.insecure, self.proxy = timeout, insecure, proxy
        if proxy and transport == "websocket":
            # the WebSocket client does not go through the proxy, so it would skip the operator's egress control
            raise EngineError("--transport websocket cannot be used with --proxy; use polling or auto")
        self.transport = "polling" if proxy and transport == "auto" else transport
        self.version = 4
        self.sid = None
        self.handshake = {}
        self.handshake_headers = {}
        self.ws = None
        self.pending = []
        self.requests = 0
        self._inbox = queue.Queue()
        self._poller = None
        self._closing = False
        self._last_ping = time.monotonic()

    # -- long polling ----------------------------------------------------------------------------------------
    def _http(self, method, body=None, timeout=None):
        params = dict(self.query, EIO=str(self.version), transport="polling", t=str(int(time.time() * 1000)))
        if self.sid:
            params["sid"] = self.sid
        target = f"{self.path}?{urlencode(params)}"
        secure = self.base.scheme == "https"
        host, port = self.base.hostname, self.base.port or (443 if secure else 80)
        if self.proxy:
            proxy = urlsplit(self.proxy)
            conn = http.client.HTTPConnection(proxy.hostname, proxy.port or 8080, timeout=timeout or self.timeout)
            if secure:
                # Security report (20 Dec 2026): the tunnel was opened with certificate checks off. http.client
                # checks the certificate against the tunnel host (the target), so the normal context is enough.
                conn = http.client.HTTPSConnection(proxy.hostname, proxy.port or 8080, timeout=timeout or self.timeout,
                                                   context=_context(self.insecure))
                conn.set_tunnel(host, port)
            else:
                target = f"http://{self.base.netloc}{target}"
        elif secure:
            conn = http.client.HTTPSConnection(host, port, timeout=timeout or self.timeout,
                                               context=_context(self.insecure))
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout or self.timeout)
        headers = dict(self.headers)
        if body is not None:
            headers["Content-Type"] = "text/plain;charset=UTF-8"
        self.requests += 1
        try:
            conn.request(method, target, body=body.encode("utf-8") if body is not None else None, headers=headers)
            resp = conn.getresponse()
            data = resp.read(MAX_MESSAGE).decode("utf-8", "replace")
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
        finally:
            conn.close()

    def _split(self, text):
        if self.version == 3:
            return decode_v3(text)
        return [p for p in text.split("\x1e") if p]

    def _open_polling(self):
        status, headers, text = self._http("GET")
        if status != 200:
            if "Unsupported protocol version" in text and self.version == 4:
                self.version = 3
                return self._open_polling()
            raise EngineError(f"HTTP {status}: {text[:200]}")
        if text[:1].isdigit() and ":" in text[:6] and not text.startswith("0{"):
            self.version = 3          # an old server answers in its own format whatever version was asked for
        packets = self._split(text)
        if not packets or not packets[0].startswith("0"):
            raise EngineError("this address does not answer like Socket.IO")
        self.handshake = json.loads(packets[0][1:])
        self.handshake_headers = headers
        self.sid = self.handshake["sid"]
        self.pending = packets[1:]

    # -- WebSocket -------------------------------------------------------------------------------------------
    def _detect(self):
        """Which protocol version does the server speak? Asked over plain HTTP, then that session is closed."""
        try:
            self._open_polling()
        except (EngineError, OSError, ValueError, KeyError):
            return False
        try:
            self._http("POST", encode_v3(["1"]) if self.version == 3 else "1", timeout=3)
        except Exception:
            pass
        self.sid, self.pending = None, []
        return True

    def _open_websocket(self, detected):
        scheme = "wss" if self.base.scheme == "https" else "ws"
        params = dict(self.query, EIO=str(self.version), transport="websocket")
        url = f"{scheme}://{self.base.netloc}{self.path}?{urlencode(params)}"
        self.requests += 1
        self.ws = WebSocket(url, self.headers, self.timeout, self.insecure)
        first = self.ws.recv(self.timeout)
        if not first or not first.startswith("0"):
            self.ws.close()
            self.ws = None
            raise EngineError("this address does not answer like Socket.IO")
        self.handshake = json.loads(first[1:])
        self.handshake_headers = self.ws.response_headers
        self.sid = self.handshake["sid"]
        if not detected and "maxPayload" not in self.handshake:
            # long polling is switched off, so the version could not be asked. Old servers connect the default
            # namespace by themselves: an unrequested '40' right after the handshake means protocol version 3.
            early = self.ws.recv(0.6)
            if early == "40":
                self.version = 3
            elif early:
                self.pending.append(early)

    def _poll_loop(self):
        wait = (self.handshake.get("pingInterval", 25000) + self.handshake.get("pingTimeout", 20000)) / 1000 + 5
        while not self._closing:
            try:
                status, _, text = self._http("GET", timeout=wait)
            except Exception as exc:
                if not self._closing:
                    self._inbox.put(EngineError(f"{type(exc).__name__}: {exc}"))
                return
            if status != 200:
                if not self._closing:
                    self._inbox.put(EngineError(f"HTTP {status}: {text[:200]}"))
                return
            for packet in self._split(text):
                self._inbox.put(packet)

    # -- common ----------------------------------------------------------------------------------------------
    def open(self):
        """WebSocket when the server offers it, long polling otherwise (and always through a proxy)."""
        try:
            if self.transport == "polling":
                self._open_polling()
            else:
                detected = self._detect()
                try:
                    self._open_websocket(detected)
                    self.transport = "websocket"
                    return self
                except (EngineError, OSError) as exc:
                    if self.transport == "websocket" or not detected:
                        raise EngineError(str(exc))
                    self._open_polling()
            self.transport = "polling"
            self._poller = threading.Thread(target=self._poll_loop, daemon=True)
            self._poller.start()
            return self
        except (OSError, ValueError, KeyError) as exc:
            raise EngineError(f"{type(exc).__name__}: {exc}")

    def send(self, packet):
        try:
            if self.ws:
                self.ws.send(packet)
            else:
                status, _, text = self._http("POST", encode_v3([packet]) if self.version == 3 else packet)
                if status != 200:
                    raise EngineError(f"HTTP {status}: {text[:200]}")
        except OSError as exc:
            raise EngineError(f"{type(exc).__name__}: {exc}")

    def recv(self, timeout):
        """Packets that arrive within `timeout` seconds. Keeps the connection alive by itself."""
        if self.version == 3 and time.monotonic() - self._last_ping > 15:
            self._last_ping = time.monotonic()
            self.send("2")                  # version 3: the client pings
        if self.pending:
            packets, self.pending = self.pending, []
        elif self.ws:
            message = self.ws.recv(timeout)
            packets = [message] if message else []
        else:
            packets = []
            try:
                item = self._inbox.get(timeout=timeout)
                while True:
                    if isinstance(item, Exception):
                        raise item
                    packets.append(item)
                    item = self._inbox.get_nowait()
            except queue.Empty:
                pass
        out = []
        for packet in packets:
            if packet == "2":
                self.send("3")              # version 4: the server pings
            elif packet in ("3", "6"):
                continue
            elif packet.startswith("1"):
                raise EngineError("connection closed by the server")
            else:
                out.append(packet)
        return out

    def close(self):
        self._closing = True
        try:
            if self.ws:
                self.ws.send("1")
                self.ws.close()
            elif self.sid:
                self._http("POST", encode_v3(["1"]) if self.version == 3 else "1", timeout=3)
        except Exception:
            pass
