"""A stand-in Socket.IO server (Engine.IO 3 or 4, long polling and WebSocket). Standard library only, for offline tests."""

import base64
import hashlib
import json
import queue
import struct
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def v3_encode(packets):
    return "".join(f"{len(p.encode('utf-16-le')) // 2}:{p}" for p in packets)


def v3_decode(text):
    out, pos = [], 0
    while pos < len(text):
        colon = text.index(":", pos)
        length = int(text[pos:colon])
        out.append(text[colon + 1:colon + 1 + length])
        pos = colon + 1 + length
    return out


class FakeSocketIO:
    """namespaces: {"/name": {"auth": callable(info) -> user or None (None = refuse), "push": [(event, callable(user))],
    "handlers": {event: callable(user, args) -> answer}}}. A namespace without "auth" accepts everyone."""

    def __init__(self, namespaces, version=4, polling=True, websocket=True, check_origin=False, cors=True,
                 any_namespace=False):
        self.namespaces, self.version, self.polling, self.websocket = namespaces, version, polling, websocket
        self.check_origin, self.cors, self.any_namespace = check_origin, cors, any_namespace
        self.sessions = {}
        self.received = []                  # (namespace, event, user) for every event a client sent
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _send(self, status, text):
                data = text.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/plain; charset=UTF-8")
                self.send_header("Content-Length", str(len(data)))
                origin = self.headers.get("Origin")
                if origin and outer.cors:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)
                self.close_connection = True

            def do_GET(self):
                outer.http(self, "GET")

            def do_POST(self):
                outer.http(self, "POST")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    # -- Socket.IO logic ---------------------------------------------------------------------------------------
    def _handshake(self):
        body = {"sid": uuid.uuid4().hex[:20], "upgrades": ["websocket"] if self.websocket else [],
                "pingInterval": 25000, "pingTimeout": 20000}
        if self.version == 4:
            body["maxPayload"] = 1000000
        return body

    def _connect(self, info, namespace, auth, query, out):
        prefix = "" if namespace == "/" else namespace + ","
        spec = self.namespaces.get(namespace)
        if spec is None and self.any_namespace:
            spec = {}
        if spec is None:
            return out("44" + prefix + ('{"message":"Invalid namespace"}' if self.version == 4 else '"Invalid namespace"'))
        user = "anyone"
        if spec.get("auth"):
            user = spec["auth"](dict(info, auth=auth or {}, query=dict(info["query"], **(query or {}))))
            if user is None:
                return out("44" + prefix + ('{"message":"not authorised"}' if self.version == 4 else '"not authorised"'))
        info["users"][namespace] = user
        out("40" + prefix + ('{"sid":"x"}' if self.version == 4 else ""))
        for event, make in spec.get("push", []):
            out("42" + prefix + json.dumps([event, make(user)]))

    def _message(self, info, text, out):
        """text is a Socket.IO packet (without the Engine.IO '4')."""
        kind, rest = text[:1], text[1:]
        namespace = "/"
        if rest.startswith("/"):
            end = rest.find(",")
            namespace, rest = (rest, "") if end < 0 else (rest[:end], rest[end + 1:])
        query = {}
        if "?" in namespace:
            namespace, raw = namespace.split("?", 1)
            query = {k: v[0] for k, v in parse_qs(raw).items()}
        if kind == "0":
            auth = json.loads(rest) if rest.startswith("{") else None
            return self._connect(info, namespace, auth, query, out)
        if kind == "2" and namespace in info["users"]:
            digits = ""
            while rest[:1].isdigit():
                digits, rest = digits + rest[0], rest[1:]
            data = json.loads(rest)
            user = info["users"][namespace]
            self.received.append((namespace, data[0], user))
            handler = (self.namespaces.get(namespace) or {}).get("handlers", {}).get(data[0])
            if handler and digits:
                prefix = "" if namespace == "/" else namespace + ","
                out("43" + prefix + digits + json.dumps([handler(user, data[1:])]))

    def _packet(self, info, packet, out):
        if packet.startswith("4"):
            self._message(info, packet[1:], out)
        elif packet == "2":
            out("3")

    def _info(self, handler, query):
        return {"headers": {k.lower(): v for k, v in handler.headers.items()}, "users": {},
                "query": {k: v[0] for k, v in query.items() if k not in ("EIO", "transport", "t", "sid")}}

    # -- transports --------------------------------------------------------------------------------------------
    def http(self, handler, method):
        parts = urlsplit(handler.path)
        query = parse_qs(parts.query)
        if parts.path != "/socket.io/":
            return handler._send(404, "not found")
        asked = int((query.get("EIO") or ["4"])[0])
        if self.version == 4 and asked != 4:
            return handler._send(400, '{"code":5,"message":"Unsupported protocol version"}')
        if self.check_origin and handler.headers.get("Origin") and "trusted" not in handler.headers["Origin"]:
            return handler._send(403, '{"code":4,"message":"Forbidden"}')
        transport = (query.get("transport") or [""])[0]
        if transport == "websocket":
            if not self.websocket or handler.headers.get("Upgrade", "").lower() != "websocket":
                return handler._send(400, '{"code":0,"message":"Transport unknown"}')
            return self._websocket(handler, query)
        if transport != "polling" or not self.polling:
            return handler._send(400, '{"code":0,"message":"Transport unknown"}')
        encode = v3_encode if self.version == 3 else (lambda packets: "\x1e".join(packets))
        sid = (query.get("sid") or [None])[0]
        if sid is None:
            body = self._handshake()
            info = self._info(handler, query)
            info["queue"] = queue.Queue()
            self.sessions[body["sid"]] = info
            first = ["0" + json.dumps(body)]
            if self.version == 3:
                self._connect(info, "/", None, None, first.append)
            return handler._send(200, encode(first))
        info = self.sessions.get(sid)
        if info is None:
            return handler._send(400, '{"code":1,"message":"Session ID unknown"}')
        if method == "POST":
            text = handler.rfile.read(int(handler.headers.get("Content-Length", 0))).decode("utf-8")
            for packet in (v3_decode(text) if self.version == 3 else text.split("\x1e")):
                if packet == "1":
                    self.sessions.pop(sid, None)
                    info["queue"].put("6")
                else:
                    self._packet(info, packet, info["queue"].put)
            return handler._send(200, "ok")
        packets = []
        try:
            packets.append(info["queue"].get(timeout=0.4))
            while True:
                packets.append(info["queue"].get_nowait())
        except queue.Empty:
            pass
        return handler._send(200, encode(packets or ["6"]))

    def _websocket(self, handler, query):
        accept = base64.b64encode(hashlib.sha1((handler.headers["Sec-WebSocket-Key"] + GUID).encode()).digest()).decode()
        handler.wfile.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                             f"Sec-WebSocket-Accept: {accept}\r\n\r\n").encode())
        handler.wfile.flush()
        handler.close_connection = True
        sock = handler.connection
        lock = threading.Lock()

        def out(text):
            data = text.encode("utf-8")
            head = bytes([0x81]) + (bytes([len(data)]) if len(data) < 126 else bytes([126]) + struct.pack(">H", len(data)))
            with lock:
                sock.sendall(head + data)

        def take(count):
            data = b""
            while len(data) < count:
                chunk = handler.rfile.read(count - len(data))
                if not chunk:
                    raise ConnectionError
                data += chunk
            return data

        info = self._info(handler, query)
        out("0" + json.dumps(self._handshake()))
        if self.version == 3:
            self._connect(info, "/", None, None, out)
        try:
            while True:
                first, second = take(2)
                length = second & 0x7F
                if length == 126:
                    length = struct.unpack(">H", take(2))[0]
                mask = take(4)
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(take(length)))
                if first & 0x0F == 8 or payload == b"1":
                    return
                self._packet(info, payload.decode("utf-8"), out)
        except (ConnectionError, OSError, ValueError):
            return
