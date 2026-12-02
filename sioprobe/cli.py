"""Command line."""

import argparse
import datetime
import json
import os
import sys

from . import __version__
from .core import GUESS_NAMESPACES, ConfigError, analyze, normalise, run
from .eio import EngineError
from .report import SEVERITIES, counts, to_html, to_json, to_markdown


def say(text=""):
    print(text, file=sys.stderr, flush=True)


def load_env_file(path):
    """NAME=value lines into the environment, so tokens can live in a private file next to the configuration."""
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                name, value = line.split("=", 1)
                os.environ[name.strip()] = value.strip()


def _config_from_flags(args):
    identity = {}
    if args.auth:
        try:
            identity["auth"] = json.loads(args.auth)
        except ValueError:
            raise ConfigError("--auth must be JSON, for example --auth '{\"token\": \"...\"}'")
    for header in args.header or []:
        name, sep, value = header.partition(":")
        if not sep:
            raise ConfigError(f"--header needs 'Name: value', got '{header}'")
        identity.setdefault("headers", {})[name.strip()] = value.strip()
    for pair in args.query or []:
        name, sep, value = pair.partition("=")
        if not sep:
            raise ConfigError(f"--query needs name=value, got '{pair}'")
        identity.setdefault("query", {})[name] = value
    cfg = {"url": args.url, "namespaces": args.namespace or ["/"], "identities": {}}
    if identity:
        cfg["identities"]["you"] = identity
        cfg["owner"] = "you"
    return cfg


def execute(cfg, args):
    cfg = normalise(cfg)
    if args.path:
        cfg["path"] = args.path
    if args.listen is not None:
        cfg["listen"] = args.listen
    options = dict(transport=args.transport, timeout=args.timeout, insecure=args.insecure, proxy=args.proxy)
    allow_emit = getattr(args, "allow_emit", False)
    say(f"socketio-probe {__version__}: {cfg['url']}{cfg['path']}, identities: {', '.join(cfg['identities'])}"
        + ("; EVENTS WILL BE SENT" if allow_emit and cfg["emits"] else "; listening only"))
    result = run(cfg, options, allow_emit=allow_emit, guess=args.guess, pause=args.pause, say=say)
    result["collected"] = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    findings, notes = analyze(cfg, result)
    os.makedirs(args.out, exist_ok=True)
    for name, text in (("report.md", to_markdown(result, findings, notes)),
                       ("report.json", to_json(result, findings, notes, __version__)),
                       ("report.html", to_html(result, findings, notes, cfg["public"]))):
        with open(os.path.join(args.out, name), "w", encoding="utf-8") as handle:
            handle.write(text)
    total = counts(findings)
    say("findings: " + ", ".join(f"{total[s]} {s}" for s in SEVERITIES[1:]))
    for f in findings:
        if f["severity"] != "info":
            say(f"  [{f['severity']}] {f['id']} {f['title']} ({len(f['items'])})")
    for note in notes:
        say(f"  note: {note}")
    say(f"reports: {os.path.join(args.out, 'report.html')} (open in a browser), report.md and report.json next to it")
    return 1 if any(f["severity"] in ("high", "medium") for f in findings) and not args.no_fail else 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="sioprobe",
        description="Who can connect to which Socket.IO namespace, and what do they receive? Use it only on systems "
                    "you own or are authorised in writing to test.")
    parser.add_argument("--version", action="version", version=__version__)
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--path", help="Socket.IO path on the server (default /socket.io/)")
    shared.add_argument("--listen", type=float, help="seconds to listen on each connection (default 3)")
    shared.add_argument("--guess", action="store_true", help=f"also try {len(GUESS_NAMESPACES)} common namespace names")
    shared.add_argument("--transport", choices=["auto", "websocket", "polling"], default="auto")
    shared.add_argument("--pause", type=float, default=0.3, help="seconds between connections (default 0.3)")
    shared.add_argument("--timeout", type=float, default=10.0)
    shared.add_argument("--proxy", help="for example http://127.0.0.1:8080 (uses long polling, which a proxy can show)")
    shared.add_argument("--insecure", action="store_true", help="do not verify the TLS certificate")
    shared.add_argument("--no-fail", action="store_true", help="exit with 0 even when there are findings")
    shared.add_argument("-o", "--out", default="sioprobe-out", help="output folder")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", parents=[shared], help="quick check from the command line, no configuration file")
    check.add_argument("url", help="address of the application, for example https://app.example.com")
    check.add_argument("-n", "--namespace", action="append", help="namespace to check; repeatable (default /)")
    check.add_argument("--auth", help="your sign-in data as JSON, as the application sends it on connect")
    check.add_argument("--header", action="append", help="your sign-in header, for example 'Cookie: session=...'")
    check.add_argument("--query", action="append", help="your sign-in query value, for example token=...")

    full = sub.add_parser("run", parents=[shared], help="several users and events, from a configuration file")
    full.add_argument("config")
    full.add_argument("--env-file", help="NAME=value lines for the ${NAME} references in the configuration")
    full.add_argument("--allow-emit", action="store_true",
                      help="send the events listed in the configuration. Events can change data: use test data")
    args = parser.parse_args(argv)
    try:
        if args.command == "check":
            cfg = _config_from_flags(args)
        else:
            if args.env_file:
                load_env_file(args.env_file)
            with open(args.config, "r", encoding="utf-8") as handle:
                cfg = json.load(handle)
        sys.exit(execute(cfg, args))
    except (ConfigError, EngineError, OSError, ValueError) as exc:
        say(f"error: {exc}")
        sys.exit(2)
    except KeyboardInterrupt:
        say("stopped")
        sys.exit(130)


if __name__ == "__main__":
    main()
