# Changelog

## 1.0.0

First release.

- `check`: a quick look from the command line: which namespaces accept a connection without sign-in, and with yours.
- `run`: several users from a configuration file; compares what each receives and, with `--allow-emit`, the answers
  to the events you list.
- Speaks Socket.IO 2, 3 and 4 (Engine.IO protocol versions 3 and 4) over WebSocket and long polling, with no
  dependencies.
- Checks whether another website can open a connection with the user's cookies.
- HTML, Markdown and JSON reports. A Docker lab with two servers that have access control mistakes built in.
