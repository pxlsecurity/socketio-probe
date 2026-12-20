import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fake_socketio import FakeSocketIO  # noqa: E402
from sioprobe import cli  # noqa: E402
from sioprobe.eio import decode_v3, encode_v3  # noqa: E402
from sioprobe.sio import Session, parse  # noqa: E402

TOKENS = {"t-alice": "alice", "t-bob": "bob"}
ORDERS = {1001: {"id": 1001, "owner": "alice", "address": "12 Vitosha Blvd, Sofia", "item": "Laptop"},
          1002: {"id": 1002, "owner": "bob", "address": "4 Rakovski St, Plovdiv", "item": "Monitor"}}


def by_token(info):
    return TOKENS.get(info["auth"].get("token") or info["query"].get("token"))


def by_cookie(info):
    cookie = info["headers"].get("cookie", "")
    return TOKENS.get(cookie.split("session=")[-1]) if "session=" in cookie else None


def shop():
    return {
        "/": {"push": [("ticker", lambda user: {"item": "Laptop", "price": 1899})]},
        "/orders": {"auth": by_token,
                    "push": [("order:update", lambda user: [o for o in ORDERS.values() if o["owner"] == user])],
                    "handlers": {"order:get": lambda user, args: ORDERS.get(args[0]["id"]),
                                 "profile:get": lambda user, args: {"name": user, "email": f"{user}@shop.example"}}},
        "/admin": {"push": [("audit", lambda user: {"event": "login", "user": "alice@shop.example"})],
                   "handlers": {"users:list": lambda user, args: [{"name": n} for n in TOKENS.values()]}},
        "/support": {"auth": by_cookie, "push": [("ticket", lambda user: {"owner": user, "text": "Where is my order?"})]},
        "/quiet": {},
    }


CONFIG = {
    "namespaces": ["/", "/orders", "/admin", "/support", "/quiet"], "owner": "alice", "public": ["/"], "listen": 0.4,
    "identities": {"alice": {"auth": {"token": "t-alice"}, "headers": {"Cookie": "session=t-alice"}},
                   "bob": {"auth": {"token": "t-bob"}, "headers": {"Cookie": "session=t-bob"}}},
    "emits": [{"name": "order 1001", "namespace": "/orders", "event": "order:get", "args": [{"id": 1001}]},
              {"name": "own profile", "namespace": "/orders", "event": "profile:get"},
              {"name": "user list", "namespace": "/admin", "event": "users:list"}]}


def run(argv):
    out = tempfile.mkdtemp()
    code = 0
    with contextlib.redirect_stderr(io.StringIO()) as err:
        try:
            cli.main(argv + ["--pause", "0", "-o", out])
        except SystemExit as exc:
            code = exc.code
    report = None
    if os.path.exists(os.path.join(out, "report.json")):
        with open(os.path.join(out, "report.json"), encoding="utf-8") as handle:
            report = json.load(handle)
    return code, report, err.getvalue(), out


def run_config(server, extra=(), **changes):
    cfg = dict(json.loads(json.dumps(CONFIG)), url=server.url, **changes)
    folder = tempfile.mkdtemp()
    path = os.path.join(folder, "config.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(cfg, handle)
    return run(["run", path] + list(extra))


def ids(report):
    return {f["id"]: f for f in report["findings"]}


def states(report, namespace):
    return {name: cell["state"] for name, cell in report["matrix"][namespace].items()}


class Protocol(unittest.TestCase):
    def test_old_payload_format_counts_like_javascript(self):
        packets = ['42["msg","Тест ✓ 😀"]', "40", '42/admin,["a",{"b":1}]']
        self.assertEqual(decode_v3(encode_v3(packets)), packets)
        self.assertEqual(encode_v3(["4😀"]), "3:4😀")            # an emoji counts as two units

    def test_packets(self):
        self.assertEqual(parse('40/admin,{"sid":"x"}'), ("0", "/admin", None, {"sid": "x"}))
        self.assertEqual(parse('44/orders,{"message":"no"}'), ("4", "/orders", None, {"message": "no"}))
        self.assertEqual(parse('42["tick",{"a":1}]'), ("2", "/", None, ["tick", {"a": 1}]))
        self.assertEqual(parse('43/orders,7[{"id":1}]'), ("3", "/orders", 7, [{"id": 1}]))
        self.assertEqual(parse('451-/admin,["file",{"_placeholder":true,"num":0}]')[:2], ("5", "/admin"))
        self.assertEqual(parse('44/orders,"not authorised"'), ("4", "/orders", None, "not authorised"))


class FullRun(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = FakeSocketIO(shop())
        cls.code, cls.report, cls.err, cls.out = run_config(cls.server, ["--allow-emit"])

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    def test_matrix(self):
        self.assertEqual(self.code, 1, self.err)
        self.assertEqual(states(self.report, "/orders"), {"alice": "CONNECTED", "bob": "CONNECTED", "anonymous": "REFUSED"})
        self.assertEqual(states(self.report, "/admin")["anonymous"], "CONNECTED")
        self.assertEqual(states(self.report, "/support")["anonymous"], "REFUSED")
        self.assertEqual(self.report["matrix"]["/orders"]["anonymous"]["reason"], "not authorised")
        self.assertIn("order:update", self.report["matrix"]["/orders"]["alice"]["events"])

    def test_findings(self):
        found = ids(self.report)
        self.assertEqual(len(found["SIO-01"]["items"]), 1)
        self.assertTrue(found["SIO-01"]["items"][0].startswith("/admin: received audit; got an answer to user list"))
        self.assertEqual(found["SIO-02"]["items"], ["/quiet: connected, nothing received in 0.4 seconds"])
        wrong = " | ".join(found["SIO-03"]["items"])
        self.assertIn("/orders order 1001: bob received the same answer as alice", wrong)
        self.assertIn("12 Vitosha Blvd", wrong)
        self.assertNotIn("own profile", wrong)                 # each user got their own profile
        self.assertIn("/admin audit: bob received the same content as alice", found["SIO-04"]["items"][0])
        self.assertFalse(any("ticker" in item for item in found["SIO-04"]["items"]))     # "/" is listed as public
        self.assertEqual(sorted(found["SIO-05"]["items"]), [
            "/support as alice: connection accepted with Origin https://sio-probe.invalid",
            "/support as bob: connection accepted with Origin https://sio-probe.invalid"])
        self.assertNotIn("SIO-08", found)

    def test_reports(self):
        for name in ("report.html", "report.md", "report.json"):
            self.assertTrue(os.path.getsize(os.path.join(self.out, name)) > 300, name)
        with open(os.path.join(self.out, "report.html"), encoding="utf-8") as handle:
            page = handle.read()
        self.assertIn("class='OPEN'", page)
        self.assertIn("SIO-03", page)


class Variants(unittest.TestCase):
    def test_nothing_is_sent_without_permission(self):
        server = FakeSocketIO(shop())
        try:
            code, report, err, _ = run_config(server)
        finally:
            server.close()
        self.assertEqual(server.received, [])
        self.assertNotIn("SIO-03", ids(report))
        self.assertIn("3 event(s) in the configuration were not sent", " ".join(report["notes"]))

    def test_long_polling_gives_the_same_picture(self):
        server = FakeSocketIO(shop(), websocket=False)
        try:
            code, report, err, _ = run_config(server, ["--allow-emit"])
        finally:
            server.close()
        self.assertEqual(report["matrix"]["/orders"]["alice"]["transport"], "polling")
        self.assertEqual(states(report, "/orders"), {"alice": "CONNECTED", "bob": "CONNECTED", "anonymous": "REFUSED"})
        self.assertIn("SIO-03", ids(report))
        self.assertNotIn("SIO-05", ids(report))       # the cross-site check needs WebSocket; here it cannot connect

    def test_old_server_and_token_in_the_query(self):
        for polling in (True, False):
            server = FakeSocketIO(shop(), version=3, polling=polling)
            try:
                code, report, err, _ = run(["check", server.url, "-n", "/orders", "-n", "/admin", "--query",
                                            "token=t-alice", "--listen", "0.4"])
            finally:
                server.close()
            self.assertEqual(states(report, "/orders"), {"you": "CONNECTED", "anonymous": "REFUSED"}, err)
            self.assertEqual(report["matrix"]["/orders"]["anonymous"]["reason"], "not authorised")
            self.assertEqual(report["matrix"]["/orders"]["you"]["version"], 3)
            self.assertIn("SIO-07", ids(report))
            self.assertIn("SIO-01", ids(report))

    def test_default_namespace_alone_is_a_low_finding(self):
        server = FakeSocketIO(shop())
        try:
            code, report, err, _ = run(["check", server.url, "--listen", "0.4"])
        finally:
            server.close()
        self.assertEqual(code, 0)
        self.assertEqual(ids(report)["SIO-08"]["severity"], "low")
        self.assertNotIn("SIO-01", ids(report))

    def test_guessing_namespaces(self):
        server = FakeSocketIO(shop())
        try:
            code, report, err, _ = run(["check", server.url, "--guess", "--listen", "0.3"])
        finally:
            server.close()
        self.assertEqual(sorted(report["matrix"]), ["/", "/admin", "/orders", "/support"])
        server = FakeSocketIO(shop(), any_namespace=True)
        try:
            code, report, err, _ = run(["check", server.url, "--guess", "--listen", "0.3"])
        finally:
            server.close()
        self.assertEqual(list(report["matrix"]), ["/"])
        self.assertIn("accepts any namespace name", err)

    def test_origin_check_on_the_server_stops_other_websites(self):
        server = FakeSocketIO(shop(), check_origin=True, cors=False)
        try:
            code, report, err, _ = run_config(server)
        finally:
            server.close()
        self.assertNotIn("SIO-05", ids(report))
        self.assertNotIn("SIO-06", ids(report))
        self.assertTrue(all(c["state"] != "CONNECTED" for c in report["cross_site"]))
        # every namespace each cookie user entered, open ones included (report, 19 Dec 2026)
        self.assertGreaterEqual(len(report["cross_site"]), 4)

    def test_expired_identity_is_called_out(self):
        server = FakeSocketIO(shop())
        try:
            code, report, err, _ = run_config(server, namespaces=["/orders"], identities={
                "alice": {"auth": {"token": "t-alice"}}, "carol": {"auth": {"token": "expired"}}})
        finally:
            server.close()
        self.assertIn("identity 'carol' was refused everywhere", " ".join(report["notes"]))

    def test_errors_are_explained(self):
        server = FakeSocketIO(shop())
        try:
            code, report, err, _ = run(["check", server.url, "--path", "/elsewhere/"])
            self.assertEqual(code, 2)
            self.assertIn("no Socket.IO server answered", err)
            code, _, err, _ = run_config(server, identities={"alice": {"token": "x"}})
            self.assertEqual(code, 2)
            self.assertIn("unknown key(s) token", err)
            code, _, err, _ = run_config(server, identities={"alice": {"auth": {"token": "${SIOPROBE_NOT_SET}"}}})
            self.assertIn("SIOPROBE_NOT_SET", err)
        finally:
            server.close()

    def test_session_api(self):
        server = FakeSocketIO(shop())
        try:
            session = Session(server.url, "/orders", auth={"token": "t-bob"})
            self.assertTrue(session.connect())
            answered, data = session.emit("order:get", [{"id": 1002}])
            session.close()
        finally:
            server.close()
        self.assertTrue(answered)
        self.assertEqual(data[0]["owner"], "bob")


@unittest.skipUnless(os.environ.get("SIOPROBE_LAB"), "set SIOPROBE_LAB=http://127.0.0.1:8086 to run against the Docker lab")
class Lab(unittest.TestCase):
    def test_lab(self):
        lab = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lab")
        code, report, err, _ = run(["run", os.path.join(lab, "config.json"), "--env-file",
                                    os.path.join(lab, "tokens.env"), "--allow-emit", "--listen", "1.5"])
        found = ids(report)
        self.assertEqual(code, 1, err)
        self.assertTrue(found["SIO-01"]["items"][0].startswith("/admin"))
        self.assertIn("bob received the same answer as alice", found["SIO-03"]["items"][0])
        self.assertEqual(len(found["SIO-05"]["items"]), 2)
        self.assertEqual(states(report, "/orders")["anonymous"], "REFUSED")

    def test_lab_old_server(self):
        if not os.environ.get("SIOPROBE_LAB_V2"):
            self.skipTest("set SIOPROBE_LAB_V2=http://127.0.0.1:8087")
        for transport in ("auto", "polling"):
            code, report, err, _ = run(["check", os.environ["SIOPROBE_LAB_V2"], "-n", "/orders", "-n", "/admin",
                                        "--query", "token=lab-token-alice", "--transport", transport])
            self.assertEqual(states(report, "/orders"), {"you": "CONNECTED", "anonymous": "REFUSED"}, err)
            self.assertIn("SIO-07", ids(report))


if __name__ == "__main__":
    unittest.main()


class PushedEventsPairwise(unittest.TestCase):
    """SIO-04 compares every pair of signed-in users, not only against the owner (report, 19 Dec 2026)."""

    def run_analyze(self, events, owner="alice"):
        from sioprobe import core
        ids = {n: {"auth": {"token": n}} for n in events}
        cfg = {"identities": ids, "owner": owner, "public": [], "shared_events": [], "emits": [],
               "url": "http://127.0.0.1:1", "path": "/socket.io/"}
        cell = lambda e: {"state": "CONNECTED", "events": {"order:update": {"first": e}}}
        result = {"matrix": {"/orders": {n: cell(e) for n, e in events.items()}}, "emits_sent": False,
                  "cross_site": [], "server": {}, "namespaces": ["/orders"], "requests": 0, "guessed": [],
                  "any_namespace": None}
        findings, _ = core.analyze(cfg, result)
        return [f for f in findings if f["id"] == "SIO-04"]

    def test_two_non_owners_with_identical_content(self):
        bob = [{"order": 2002, "address": "1 Lane", "iban": "DE89370400440532013000"}]
        hits = self.run_analyze({"alice": [{"order": 1001, "address": "9 Road", "iban": "DE02120300000000202051"}],
                                 "bob": bob, "carol": bob})
        self.assertEqual(len(hits), 1)
        self.assertIn("carol received the same content as bob", hits[0]["items"][0])

    def test_without_owner_and_distinct_content(self):
        bob = [{"order": 2002, "iban": "DE89370400440532013000"}]
        self.assertEqual(len(self.run_analyze({"bob": bob, "carol": bob}, owner=None)), 1)
        self.assertEqual(self.run_analyze({"bob": bob, "carol": [{"order": 3003, "iban": "DE02500105170137075030"}]}), [])


class CrossSiteWithOptionalSignIn(unittest.TestCase):
    """SIO-05 is still checked when anonymous may connect (report, 19 Dec 2026)."""

    def findings(self, private_events, open_to_all=True):
        from sioprobe import core
        cfg = {"identities": {"alice": {"headers": {"Cookie": "s=1"}}}, "owner": "alice", "public": [],
               "shared_events": [], "emits": [], "url": "http://127.0.0.1:1", "path": "/socket.io/"}
        result = {"matrix": {"/": {}}, "emits_sent": False, "server": {}, "namespaces": ["/"], "requests": 0,
                  "guessed": [], "any_namespace": None,
                  "cross_site": [{"namespace": "/", "identity": "alice", "state": "CONNECTED", "reason": "",
                                  "open_to_all": open_to_all, "private_events": private_events}]}
        return [f["id"] for f in core.analyze(cfg, result)[0]]

    def test_optional_sign_in_with_private_events_is_reported(self):
        self.assertIn("SIO-05", self.findings(["order:update"]))

    def test_open_namespace_without_private_events_is_not(self):
        self.assertNotIn("SIO-05", self.findings([]))

    def test_signed_in_only_namespace_is_reported(self):
        self.assertIn("SIO-05", self.findings([], open_to_all=False))


class PrivateEventsByContent(unittest.TestCase):
    def test_same_name_different_content_is_private(self):
        from sioprobe.core import private_events
        mine = {"order:update": {"first": [{"order": 1001, "address": "9 Road", "iban": "DE89370400440532013000"}]},
                "ticker": {"first": [{"price": 101.5}]}}
        anon = {"order:update": {"first": [{"count": 1, "public": True}]}, "ticker": {"first": [{"price": 101.5}]}}
        self.assertEqual(private_events(mine, anon), ["order:update"])
        self.assertEqual(private_events(mine, {}), ["order:update", "ticker"])
        self.assertEqual(private_events(mine, anon, shared=["order:update"]), [])


class SecondPayloadAndDuplicateEmits(unittest.TestCase):
    """Later payloads count, and repeated emits keep their own answers (reports, 19 Dec 2026)."""

    def test_private_second_payload_under_public_first(self):
        from sioprobe.core import private_events
        public = [{"count": 1, "public": True}]
        order = [{"order": 1001, "address": "9 Road", "iban": "DE89370400440532013000"}]
        mine = {"order:update": {"first": public, "payloads": [public, order]}}
        anon = {"order:update": {"first": public, "payloads": [public]}}
        self.assertEqual(private_events(mine, anon), ["order:update"])
        self.assertEqual(private_events({"order:update": {"first": public, "payloads": [public]}}, anon), [])

    def test_unnamed_emits_for_one_event_stay_apart(self):
        from sioprobe import core
        cfg = core.normalise({"url": "http://127.0.0.1:1", "identities": {"alice": {"auth": {"t": "a"}}},
                              "emits": [{"event": "order:get", "args": [1001]}, {"event": "order:get", "args": [2002]}]})
        self.assertEqual(len({e["name"] for e in cfg["emits"]}), 2)

    def test_repeated_explicit_name_is_refused(self):
        from sioprobe import core
        with self.assertRaises(core.ConfigError):
            core.normalise({"url": "http://127.0.0.1:1", "identities": {"alice": {"auth": {"t": "a"}}},
                            "emits": [{"event": "a", "name": "x"}, {"event": "b", "name": "x"}]})


class EmitConfigChecks(unittest.TestCase):
    """Emit names never collide, and emit references are checked like the top level (reports, 19 Dec 2026)."""

    def cfg(self, emits, **extra):
        from sioprobe import core
        base = {"url": "http://127.0.0.1:1", "namespaces": ["/orders"], "owner": "alice",
                "identities": {"alice": {"auth": {"t": "a"}}, "bob": {"auth": {"t": "b"}}}, "emits": emits}
        base.update(extra)
        return core.normalise(base)

    def test_generated_name_skips_explicit_names(self):
        cfg = self.cfg([{"event": "order:get", "name": "order:get #3", "namespace": "/orders"},
                        {"event": "order:get", "namespace": "/orders"}, {"event": "order:get", "namespace": "/orders"}])
        names = [e["name"] for e in cfg["emits"]]
        self.assertEqual(len(set(names)), 3, names)

    def test_namespace_without_slash_is_normalised(self):
        self.assertEqual(self.cfg([{"event": "order:get", "namespace": "orders"}])["emits"][0]["namespace"], "/orders")

    def test_emit_outside_the_visited_namespaces_is_noted(self):
        from sioprobe import core
        cfg = self.cfg([{"event": "users:list", "namespace": "admin"}])
        result = {"matrix": {"/orders": {}}, "emits_sent": True, "cross_site": [], "server": {}, "requests": 0,
                  "namespaces": ["/orders"], "guessed": [], "any_namespace": None}
        _, notes = core.analyze(cfg, result)
        self.assertTrue(any("emit 'users:list' was not sent" in n for n in notes), notes)

    def test_unknown_owner_or_allow_is_refused(self):
        from sioprobe import core
        for emit in ({"event": "e", "namespace": "/orders", "owner": "Alice"},
                     {"event": "e", "namespace": "/orders", "allow": ["carol"]}):
            with self.assertRaises(core.ConfigError, msg=str(emit)):
                self.cfg([emit])


class Sio03OwnerRecordsInsideList(unittest.TestCase):
    """SIO-03 when the owner's records sit inside another user's longer answer (report, 19 Dec 2026)."""

    def rec(self, i, who):
        return {"id": 9000 + i, "owner": who, "iban": f"DE89370400440532{i:06d}", "email": f"{who}{i}@mail.example"}

    def findings(self, bob_answer):
        from sioprobe import core
        cfg = core.normalise({"url": "http://127.0.0.1:1", "namespaces": ["/orders"], "owner": "alice",
                              "identities": {"alice": {"auth": {"t": "a"}}, "bob": {"auth": {"t": "b"}}},
                              "emits": [{"event": "accounts:list", "namespace": "/orders"}]})
        alice = [self.rec(i, "alice") for i in range(20)]
        cell = lambda data: {"state": "CONNECTED", "events": {}, "emits": {"accounts:list": {"answered": True, "data": data}}}
        result = {"matrix": {"/orders": {"alice": cell(alice), "bob": cell(bob_answer)}}, "emits_sent": True,
                  "cross_site": [], "server": {}, "requests": 0, "namespaces": ["/orders"], "guessed": [],
                  "any_namespace": None}
        return [f["id"] for f in core.analyze(cfg, result)[0]]

    def test_presence(self):
        alice = [self.rec(i, "alice") for i in range(20)]
        bob = [self.rec(i, "bob") for i in range(100, 120)]
        self.assertIn("SIO-03", self.findings(alice[:1] + bob[:19]))
        self.assertIn("SIO-03", self.findings(alice[:1]))
        self.assertNotIn("SIO-03", self.findings(bob))


class ProxyTlsVerification(unittest.TestCase):
    """Through a proxy the tunnelled https connection must still check the certificate (report, 20 Dec 2026)."""

    @classmethod
    def setUpClass(cls):
        import shutil
        import socket
        import ssl
        import subprocess
        import threading
        if not shutil.which("openssl"):
            raise unittest.SkipTest("openssl not available")
        cls.tmp = tempfile.mkdtemp()
        cert, key = os.path.join(cls.tmp, "c.pem"), os.path.join(cls.tmp, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj",
                        "/CN=wrong.example", "-keyout", key, "-out", cert], check=True, capture_output=True)
        cls.seen = []
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0)); srv.listen(5)
        cls.https_port = srv.getsockname()[1]

        def https():
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                try:
                    c = ctx.wrap_socket(c, server_side=True)
                    cls.seen.append(c.recv(65536).decode("latin-1"))
                    body = '0{"sid":"poc","upgrades":[],"pingInterval":25000,"pingTimeout":20000}'
                    c.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}".encode())
                except Exception:
                    pass
                finally:
                    c.close()

        prx = socket.socket()
        prx.bind(("127.0.0.1", 0)); prx.listen(5)
        cls.proxy_port = prx.getsockname()[1]

        def pump(a, b):
            try:
                while True:
                    d = a.recv(65536)
                    if not d:
                        break
                    b.sendall(d)
            except OSError:
                pass

        def proxy():
            while True:
                try:
                    c, _ = prx.accept()
                except OSError:
                    return
                req = b""
                while b"\r\n\r\n" not in req:
                    d = c.recv(4096)
                    if not d:
                        break
                    req += d
                up = socket.create_connection(("127.0.0.1", cls.https_port))
                c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                threading.Thread(target=pump, args=(c, up), daemon=True).start()
                threading.Thread(target=pump, args=(up, c), daemon=True).start()

        cls.socks = (srv, prx)
        threading.Thread(target=https, daemon=True).start()
        threading.Thread(target=proxy, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        for s in cls.socks:
            s.close()

    def engine(self, **kw):
        from sioprobe.eio import Engine
        return Engine(f"https://127.0.0.1:{self.https_port}", headers={"Cookie": "session=SECRET"}, timeout=5,
                      proxy=f"http://127.0.0.1:{self.proxy_port}", **kw)

    def test_bad_certificate_rejected_through_proxy(self):
        import ssl
        self.seen.clear()
        with self.assertRaises(ssl.SSLError):
            self.engine()._open_polling()
        self.assertFalse(any("session=SECRET" in r for r in self.seen))

    def test_insecure_still_allowed_on_request(self):
        e = self.engine(insecure=True)
        e._open_polling()
        self.assertEqual(e.sid, "poc")

    def test_websocket_with_proxy_refused(self):
        from sioprobe.eio import Engine, EngineError
        with self.assertRaises(EngineError):
            Engine("https://example.test", proxy="http://127.0.0.1:1", transport="websocket")
