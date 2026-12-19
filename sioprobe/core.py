"""Connects to every namespace as every identity, listens, optionally sends events, and compares the results."""

import json
import os
import re
import secrets
import time

from .compare import owner_identifiers_in, shared_values, similarity
from .eio import Engine, EngineError
from .sio import Session

FOREIGN_ORIGIN = "https://sio-probe.invalid"          # .invalid never resolves (RFC 2606)
GUESS_NAMESPACES = ["admin", "api", "chat", "notifications", "notify", "events", "live", "realtime", "ws", "socket",
                    "users", "user", "orders", "dashboard", "monitor", "metrics", "internal", "private", "support",
                    "messages", "updates", "stream", "feed", "status", "system", "debug", "dev", "test", "game",
                    "trading"]
SAME, PARTIAL = 0.9, 0.5
SAMPLE = 300


class ConfigError(Exception):
    pass


def expand(value):
    """Replaces ${NAME} with the environment variable, so tokens stay out of the configuration file."""
    def repl(match):
        name = match.group(1)
        if name not in os.environ:
            raise ConfigError(f"the configuration refers to ${{{name}}}, which is not set (use --env-file)")
        return os.environ[name]
    if isinstance(value, str):
        return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", repl, value)
    if isinstance(value, dict):
        return {k: expand(v) for k, v in value.items()}
    if isinstance(value, list):
        return [expand(v) for v in value]
    return value


def normalise(cfg):
    if not cfg.get("url"):
        raise ConfigError("the configuration needs \"url\"")
    cfg.setdefault("path", "/socket.io/")
    cfg["namespaces"] = [n if n.startswith("/") else "/" + n for n in (cfg.get("namespaces") or ["/"])]
    identities = expand(cfg.get("identities") or {})
    for name, identity in identities.items():
        unknown = set(identity) - {"auth", "headers", "query"}
        if unknown:
            raise ConfigError(f"identity '{name}': unknown key(s) {', '.join(sorted(unknown))}")
    identities.setdefault("anonymous", {})
    cfg["identities"] = identities
    owner = cfg.get("owner")
    if owner and owner not in identities:
        raise ConfigError(f"owner '{owner}' is not one of the identities")
    cfg.setdefault("listen", 3.0)
    cfg.setdefault("public", [])
    cfg["public"] = [n if n.startswith("/") else "/" + n for n in cfg["public"]]
    cfg.setdefault("shared_events", [])
    emits = cfg.setdefault("emits", [])
    # Answers are stored by name, so names must be unique (reports, 19 Dec 2026). Explicit names are collected
    # first, so a generated name can never take one; a repeated explicit name is a configuration error.
    names = set()
    for emit in emits:
        if "event" not in emit:
            raise ConfigError("every entry in \"emits\" needs \"event\"")
        if "name" in emit:
            if emit["name"] in names:
                raise ConfigError(f"emit name '{emit['name']}' is used twice; give each entry its own name")
            names.add(emit["name"])
    for index, emit in enumerate(emits, 1):
        if "name" not in emit:
            name, n = emit["event"], index
            while name in names:
                name, n = f"{emit['event']} #{n}", n + 1
            emit["name"] = name
            names.add(name)
        # Same spelling rules as the top level, and every reference must exist (report, 19 Dec 2026): an emit that
        # matches no visited namespace or names an unknown owner would otherwise be skipped without a word.
        namespace = emit.get("namespace") or "/"
        emit["namespace"] = namespace if namespace.startswith("/") else "/" + namespace
        emit.setdefault("args", [])
        emit.setdefault("allow", [])
        emit.setdefault("owner", owner)
        if emit["owner"] and emit["owner"] not in identities:
            raise ConfigError(f"emit '{emit['name']}': owner '{emit['owner']}' is not one of the identities")
        unknown = [a for a in emit["allow"] if a not in identities]
        if unknown:
            raise ConfigError(f"emit '{emit['name']}': allow names unknown identities: {', '.join(unknown)}")
        if not isinstance(emit["args"], list):
            raise ConfigError(f"emit '{emit['name']}': \"args\" must be a list")
    return cfg


def is_anonymous(identity):
    return not (identity.get("auth") or identity.get("headers") or identity.get("query"))


def _sample(value):
    text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return text if len(text) <= SAMPLE else text[:SAMPLE] + " ..."


def _session(cfg, namespace, identity, options, extra_headers=None, transport=None):
    headers = dict(identity.get("headers") or {})
    headers.update(extra_headers or {})
    opts = dict(options)
    if transport:
        opts["transport"] = transport
    return Session(cfg["url"], namespace, auth=identity.get("auth"), query=identity.get("query"), headers=headers,
                   path=cfg["path"], **opts)


def visit(cfg, namespace, identity, options, emits=(), listen=None, extra_headers=None, transport=None):
    """One connection. Returns what happened: state, reason, events received and answers to the events sent."""
    cell = {"state": "ERROR", "reason": "", "events": {}, "emits": {}, "transport": None, "requests": 0}
    session = _session(cfg, namespace, identity, options, extra_headers, transport)
    try:
        if session.connect():
            cell["state"] = "CONNECTED"
            session.listen(cfg["listen"] if listen is None else listen)
            for emit in emits:
                answered, data = session.emit(emit["event"], emit["args"])
                cell["emits"][emit["name"]] = {"answered": answered, "data": data if answered else None}
            for event in session.events:
                entry = cell["events"].setdefault(event["name"], {"count": 0, "first": None, "binary": event["binary"],
                                                                  "payloads": []})
                entry["count"] += 1
                if entry["first"] is None:
                    entry["first"] = event["args"]
                # Every distinct payload, not only the first: a public summary can come before a private update
                # under the same name (report, 19 Dec 2026). Bounded so a busy feed cannot grow without end.
                if event["args"] not in entry["payloads"] and len(entry["payloads"]) < 50:
                    entry["payloads"].append(event["args"])
        else:
            cell["state"], cell["reason"] = "REFUSED", session.refusal or ""
    except EngineError as exc:
        cell["reason"] = str(exc)
    finally:
        cell["transport"] = session.engine.transport
        cell["version"] = session.engine.version
        cell["requests"] = session.engine.requests
        session.close()
    return cell


def server_facts(cfg, options):
    engine = Engine(cfg["url"], path=cfg["path"], headers={"Origin": FOREIGN_ORIGIN}, **dict(options, transport="polling"))
    facts = {"reachable": False, "polling": False}
    try:
        engine._open_polling()
        facts.update(reachable=True, polling=True, version=engine.version, handshake={
            k: engine.handshake.get(k) for k in ("upgrades", "pingInterval", "pingTimeout", "maxPayload")})
        allow = engine.handshake_headers.get("access-control-allow-origin", "")
        facts["cors_any_origin"] = allow in (FOREIGN_ORIGIN, "*")
        facts["cors_credentials"] = engine.handshake_headers.get("access-control-allow-credentials", "") == "true" \
            and allow == FOREIGN_ORIGIN
    except Exception as exc:
        facts["polling_error"] = str(exc)
    finally:
        engine.close()
    if not facts["polling"]:
        engine = Engine(cfg["url"], path=cfg["path"], **dict(options, transport="websocket"))
        try:
            engine.open()
            facts.update(reachable=True, version=engine.version, handshake={
                k: engine.handshake.get(k) for k in ("upgrades", "pingInterval", "pingTimeout", "maxPayload")})
        except EngineError as exc:
            facts["error"] = str(exc)
        finally:
            engine.close()
    return facts


def guess_namespaces(cfg, options, pause, say):
    """Socket.IO answers 'Invalid namespace' for a name that does not exist, so names can be confirmed."""
    random_name = "/sio-probe-" + secrets.token_hex(4)
    probe = visit(cfg, random_name, {}, options, listen=0)
    if probe["state"] == "CONNECTED":
        say("  the server accepts any namespace name, so names cannot be confirmed by guessing")
        return [], True
    found = []
    for name in GUESS_NAMESPACES:
        if "/" + name in cfg["namespaces"]:
            continue
        time.sleep(pause)
        cell = visit(cfg, "/" + name, {}, options, listen=0)
        if cell["state"] == "CONNECTED" or (cell["state"] == "REFUSED" and "Invalid namespace" not in cell["reason"]):
            found.append("/" + name)
            say(f"  found namespace /{name}" + (" (open)" if cell["state"] == "CONNECTED" else f" ({cell['reason']})"))
    return found, False


def run(cfg, options, allow_emit=False, guess=False, pause=0.3, say=lambda *_: None):
    result = {"url": cfg["url"], "path": cfg["path"], "listen": cfg["listen"], "owner": cfg.get("owner"),
              "identities": list(cfg["identities"]), "matrix": {}, "cross_site": [], "requests": 0,
              "emits_sent": allow_emit, "emits": [e["name"] for e in cfg["emits"]] if allow_emit else []}
    result["server"] = server_facts(cfg, options)
    if not result["server"]["reachable"]:
        raise EngineError(f"no Socket.IO server answered at {cfg['url']}{cfg['path']} (if the application uses "
                          "another path, pass --path). Detail: "
                          + str(result["server"].get("error") or result["server"].get("polling_error")))
    result["any_namespace"] = False
    if guess:
        found, result["any_namespace"] = guess_namespaces(cfg, options, pause, say)
        cfg["namespaces"] += found
        result["guessed"] = found
    result["namespaces"] = list(cfg["namespaces"])
    for namespace in cfg["namespaces"]:
        row = result["matrix"][namespace] = {}
        emits = [e for e in cfg["emits"] if e["namespace"] == namespace] if allow_emit else []
        for name, identity in cfg["identities"].items():
            time.sleep(pause)
            cell = visit(cfg, namespace, identity, options, emits=emits)
            row[name] = cell
            result["requests"] += cell["requests"]
            events = ", ".join(f"{n} x{e['count']}" for n, e in cell["events"].items())
            say(f"  {namespace} as {name}: {cell['state']}" + (f" ({cell['reason']})" if cell["reason"] else "")
                + (f", received {events}" if events else ""))
    # another website can only abuse a connection that the browser signs in by itself, which means cookies
    for name, identity in cfg["identities"].items():
        if not any(h.lower() == "cookie" for h in (identity.get("headers") or {})):
            continue
        for namespace in cfg["namespaces"]:
            mine = result["matrix"][namespace][name]
            if mine["state"] != "CONNECTED":
                continue
            # Also when anonymous connects or the namespace is public (report, 19 Dec 2026): with optional sign-in
            # the cookie session can still receive private events that anonymous visitors do not.
            anonymous = result["matrix"][namespace].get("anonymous", {})
            open_to_all = anonymous.get("state") == "CONNECTED" or namespace in cfg["public"]
            theirs = anonymous.get("events", {}) if anonymous.get("state") == "CONNECTED" else {}
            private = private_events(mine.get("events", {}), theirs, cfg["shared_events"])
            time.sleep(pause)
            # what a browser on another site would send: the cookie, but not a token held by the application
            cookie_only = {"headers": {k: v for k, v in identity["headers"].items() if k.lower() == "cookie"}}
            cell = visit(cfg, namespace, cookie_only, options, listen=0, extra_headers={"Origin": FOREIGN_ORIGIN},
                         transport="websocket")
            result["requests"] += cell["requests"]
            result["cross_site"].append({"namespace": namespace, "identity": name, "state": cell["state"],
                                         "reason": cell["reason"], "open_to_all": open_to_all,
                                         "private_events": private})
            say(f"  {namespace} as {name} from another website: {cell['state']}")
    return result


# -- findings ----------------------------------------------------------------------------------------------------

def private_events(mine, theirs, shared=()):
    """Events the signed-in session got that anonymous did not: by content, not only by name, because a public
    and a per-user variant often share one event name (report, 19 Dec 2026)."""
    def payloads(entry):
        return entry.get("payloads") or [entry.get("first")]

    def private(name, got):
        if name not in theirs:
            return True
        public = [_text(p) for p in payloads(theirs[name])]
        return any(all(similarity(_text(p), q) < SAME for q in public) for p in payloads(got))

    return sorted(e for e, got in mine.items() if e not in shared and private(e, got))


def _text(value):
    return json.dumps(value, sort_keys=True)


def analyze(cfg, result):
    findings, notes = [], []
    owner = cfg.get("owner")
    signed_in = [n for n, i in cfg["identities"].items() if not is_anonymous(i)]

    for emit in cfg["emits"]:
        if emit["namespace"] not in cfg["namespaces"]:
            notes.append(f"emit '{emit['name']}' was not sent: its namespace {emit['namespace']} is not in "
                         f"\"namespaces\" ({', '.join(cfg['namespaces'])}), so it was not compared")

    def add(fid, severity, title, why, fix, items):
        findings.append({"id": fid, "severity": severity, "title": title, "why": why, "fix": fix, "items": items})

    open_data, open_quiet, open_default = [], [], []
    for namespace, row in result["matrix"].items():
        cell = row.get("anonymous")
        if not cell or cell["state"] != "CONNECTED" or namespace in cfg["public"]:
            continue
        got = [n for n in cell["events"] if n not in cfg["shared_events"]]
        answered = [n for n, e in cell["emits"].items() if e["answered"]]
        if got or answered:
            detail = []
            if got:
                detail.append("received " + ", ".join(got))
            if answered:
                detail.append("got an answer to " + ", ".join(answered))
            sample = next((cell["events"][n]["first"] for n in got), None)
            line = f"{namespace}: " + "; ".join(detail) + (f". First event: {_sample(sample)}" if sample else "")
            (open_default if namespace == "/" and not answered else open_data).append(line)
        elif namespace != "/":
            open_quiet.append(f"{namespace}: connected, nothing received in {cfg['listen']:g} seconds")
    if open_data:
        add("SIO-01", "high", "Namespaces that send data without sign-in",
            "Anyone who knows the address can connect and receives what the server pushes, or gets answers to "
            "events, with no account at all.",
            "Check the caller in a namespace middleware (io.of(name).use(...)) before the connection is accepted, "
            "and again in every event handler. If the namespace is meant to be open, list it under \"public\".",
            open_data)
    if open_default:
        add("SIO-08", "low", "Default namespace sends events without sign-in",
            "Many applications use the default namespace for public notices, so this is often intended. Read the "
            "first event below: if it holds anything that belongs to a user, it is a finding.",
            "If the content is not public, check the caller before the connection is accepted. If it is, list \"/\" "
            "under \"public\".", open_default)
    if open_quiet:
        add("SIO-02", "medium", "Namespaces that accept a connection without sign-in",
            "The connection is accepted with no account. Nothing arrived while listening, but events sent later, or "
            "event handlers, may be reachable. Check by hand which events the namespace handles.",
            "Check the caller in a namespace middleware before the connection is accepted.", open_quiet)

    wrong = []
    for emit in cfg["emits"] if result["emits_sent"] else []:
        row = result["matrix"].get(emit["namespace"], {})
        base = row.get(emit["owner"] or "", {}).get("emits", {}).get(emit["name"])
        if not emit["owner"]:
            notes.append(f"event '{emit['name']}': no owner set, so answers were not compared")
            continue
        if not base or not base["answered"]:
            notes.append(f"event '{emit['name']}': the owner ({emit['owner']}) got no answer, so nothing to compare")
            continue
        for name, cell in row.items():
            if name == emit["owner"] or name in emit["allow"]:
                continue
            other = cell["emits"].get(emit["name"])
            if not other or not other["answered"]:
                continue
            score = similarity(_text(base["data"]), _text(other["data"]))
            # The owner's distinctive values verbatim in the answer count however much else surrounds them.
            present = owner_identifiers_in(_text(base["data"]), _text(other["data"]), limit=0)
            if score >= PARTIAL or len(present) >= 2:
                proof = shared_values(_text(base["data"]), _text(other["data"]), limit=3) or present[:3]
                wrong.append(f"{emit['namespace']} {emit['name']}: {name} received "
                             + ("the same answer as" if score >= SAME else "part of the answer of")
                             + f" {emit['owner']}" + (f" ({'; '.join(proof)})" if proof else ""))
    if wrong:
        add("SIO-03", "high", "Event answers given to the wrong user",
            "The same event, sent by another user, returned the owner's data. The server checks who may connect but "
            "not whose data an event asks for.",
            "In each event handler, load the record through the signed-in user (for example WHERE owner = user) and "
            "refuse identifiers that belong to someone else. If the answer is meant to be shared, add the identity "
            "to \"allow\".", wrong)

    # Every pair of signed-in users, not only against the owner, and also when no owner is set (report, 19 Dec 2026).
    leaked = []
    for namespace, row in result["matrix"].items():
        if namespace in cfg["public"]:
            continue
        connected = [n for n in signed_in if row.get(n) and row[n]["state"] == "CONNECTED"]
        if owner in connected:
            connected.remove(owner)
            connected.insert(0, owner)
        for i, first in enumerate(connected):
            for second in connected[i + 1:]:
                for event, mine in row[first]["events"].items():
                    theirs = row[second]["events"].get(event)
                    if event in cfg["shared_events"] or not theirs:
                        continue
                    if similarity(_text(mine["first"]), _text(theirs["first"])) >= SAME:
                        leaked.append(f"{namespace} {event}: {second} received the same content as {first}: "
                                      f"{_sample(theirs['first'])}")
    if leaked:
        add("SIO-04", "medium", "Pushed events with the same content for different users",
            "Two users received the same event content. If the content belongs to one of them, the server "
            "broadcasts it to everyone connected. Check by hand: a price ticker is fine, an order update is not.",
            "Send personal events to a room per user (socket.join(userId); io.to(userId).emit(...)), not to the "
            "whole namespace. If the event is meant for everyone, list it under \"shared_events\".", leaked)

    # When anyone may connect, the cross-site read only matters if the cookie session gets private events.
    cross = [f"{c['namespace']} as {c['identity']}: connection accepted with Origin {FOREIGN_ORIGIN}"
             + (f"; events only signed-in users receive: {', '.join(c['private_events'])}"
                if c.get("open_to_all") else "")
             for c in result["cross_site"]
             if c["state"] == "CONNECTED" and (not c.get("open_to_all") or c.get("private_events"))]
    if cross:
        add("SIO-05", "medium", "Connections from other websites accepted with the user's cookies",
            "The browser attaches cookies to a WebSocket connection whichever site opens it, and WebSocket has no "
            "same-origin rule. A page on any site can open this connection in a signed-in visitor's browser and "
            "read what the user would receive.",
            "Check the Origin header on connect (the allowRequest option, or cors.origin with a fixed list), or sign "
            "in with a token sent in the connection's auth data and not with a cookie.", cross)
    elif result["server"].get("cors_credentials"):
        add("SIO-06", "low", "Any website may connect and read answers with credentials",
            "The server allows every origin together with credentials. No cookie-based identity was tested, so the "
            "effect is not shown; it becomes a finding as soon as sign-in uses a cookie.",
            "Set cors.origin to the application's own addresses.",
            [f"{cfg['url']}{cfg['path']}: allows origin {FOREIGN_ORIGIN} with credentials"])

    server = result["server"]
    if server.get("version") == 3:
        add("SIO-07", "low", "Old Socket.IO server (protocol version 3)",
            "Protocol version 3 means Socket.IO 2 or older on the server, which no longer receives fixes.",
            "Upgrade the server to the current Socket.IO.", [f"{cfg['url']}{cfg['path']}"])

    handshake = server.get("handshake") or {}
    info = [f"address: {cfg['url']}{cfg['path']}",
            "protocol: Engine.IO " + str(server.get("version")) + (" (Socket.IO 3 or 4)" if server.get("version") == 4
                                                                    else " (Socket.IO 2 or older)"),
            "transports: " + ", ".join((["long polling"] if server.get("polling") else [])
                                       + (handshake.get("upgrades") or []))]
    if handshake.get("maxPayload"):
        info.append(f"largest message accepted: {handshake['maxPayload']} bytes")
    if result.get("guessed"):
        info.append("namespaces found by guessing: " + ", ".join(result["guessed"]))
    if result.get("any_namespace"):
        info.append("the server accepts any namespace name")
    public = [n for n, row in result["matrix"].items() if row.get("anonymous", {}).get("state") == "CONNECTED"
              and n in cfg["public"]]
    if public:
        info.append("open without sign-in, as listed under \"public\": " + ", ".join(public))
    add("INFO-01", "info", "Server details", "Not a weakness in itself.", "No action needed.", info)

    for name in signed_in:
        states = [row[name]["state"] for row in result["matrix"].values() if name in row]
        if states and all(s != "CONNECTED" for s in states):
            notes.append(f"identity '{name}' was refused everywhere: its token or cookie may have expired, so a "
                         "refusal for this identity proves nothing")
    if cfg["emits"] and not result["emits_sent"]:
        notes.append(f"{len(cfg['emits'])} event(s) in the configuration were not sent: run with --allow-emit "
                     "(events can change data: use test data)")
    order = ["critical", "high", "medium", "low", "info"]
    findings.sort(key=lambda f: (order.index(f["severity"]), f["id"]))
    return findings, notes
