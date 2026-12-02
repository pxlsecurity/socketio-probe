"""Socket.IO on top of Engine.IO: connect to a namespace, listen, emit with acknowledgement."""

import json
import time
from urllib.parse import urlencode

from .eio import Engine, EngineError


def parse(packet):
    """An Engine.IO message ('4' + Socket.IO packet) -> (type, namespace, ack id, data)."""
    body = packet[1:]
    kind, rest = body[:1], body[1:]
    if kind in ("5", "6") and "-" in rest[:6]:           # binary event: '<attachments>-'
        rest = rest.split("-", 1)[1]
    namespace = "/"
    if rest.startswith("/"):
        end = rest.find(",")
        namespace, rest = (rest, "") if end < 0 else (rest[:end], rest[end + 1:])
        namespace = namespace.split("?")[0]
    digits = ""
    while rest[:1].isdigit():
        digits, rest = digits + rest[0], rest[1:]
    data = None
    if rest:
        try:
            data = json.loads(rest)
        except ValueError:
            data = rest
    return kind, namespace, int(digits) if digits else None, data


class Session:
    """One connection to one namespace as one identity."""

    def __init__(self, url, namespace="/", auth=None, query=None, headers=None, **engine_options):
        self.namespace = namespace if namespace.startswith("/") else "/" + namespace
        self.auth = auth
        self.query = dict(query or {})
        self.engine = Engine(url, headers=headers, query=query, **engine_options)
        self.connected = False
        self.refusal = None
        self.events = []
        self.acks = {}
        self._next_ack = 0

    def _prefix(self):
        return "" if self.namespace == "/" else self.namespace + ","

    def connect(self, wait=5.0):
        self.engine.open()
        v3 = self.engine.version == 3
        if v3 and self.namespace == "/":
            pass                                   # old servers connect the default namespace by themselves
        elif v3:
            extra = "?" + urlencode(self.query) if self.query else ""
            self.engine.send(f"40{self.namespace}{extra},")
        else:
            payload = json.dumps(self.auth) if self.auth else ""
            self.engine.send(f"40{self._prefix()}{payload}")
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline and not self.connected and self.refusal is None:
            self._pump(min(1.0, max(0.05, deadline - time.monotonic())))
        if not self.connected and self.refusal is None:
            self.refusal = "no answer to the connection request"
        return self.connected

    def _pump(self, timeout):
        for packet in self.engine.recv(timeout):
            if not packet.startswith("4"):
                continue
            kind, namespace, ack, data = parse(packet)
            if namespace != self.namespace:
                continue
            if kind == "0":
                self.connected = True
            elif kind == "4":
                self.refusal = data.get("message", str(data)) if isinstance(data, dict) else str(data)
            elif kind == "1":
                self.connected = False
                self.refusal = self.refusal or "disconnected by the server"
            elif kind in ("2", "5") and isinstance(data, list) and data:
                self.events.append({"name": str(data[0]), "args": data[1:], "binary": kind == "5"})
            elif kind in ("3", "6") and ack is not None:
                self.acks[ack] = data

    def listen(self, seconds):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline and self.connected:
            self._pump(min(1.0, max(0.05, deadline - time.monotonic())))
        return self.events

    def emit(self, event, args=(), wait=5.0):
        """Sends an event and waits for the acknowledgement. Returns (answered, data)."""
        ack_id = self._next_ack
        self._next_ack += 1
        self.engine.send(f"42{self._prefix()}{ack_id}{json.dumps([event] + list(args))}")
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline and ack_id not in self.acks and self.connected:
            self._pump(min(1.0, max(0.05, deadline - time.monotonic())))
        if ack_id in self.acks:
            return True, self.acks[ack_id]
        return False, None

    def close(self):
        self.engine.close()


__all__ = ["Session", "EngineError", "parse"]
