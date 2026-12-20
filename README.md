# socketio-probe (`sioprobe`)

Who can connect to which Socket.IO namespace, and what do they receive?

Applications check access carefully on their HTTP API and then push the same data over Socket.IO with no check at
all. A namespace such as `/admin` often accepts anyone who knows its name; an event such as `order:get` often
returns any order to any signed-in user. Proxies and scanners show little of this, because the traffic is not HTTP
requests and answers. `sioprobe` connects as each of your test users, and as nobody, listens, and shows the
difference in one table.

- **Listens by default.** It connects and records what the server pushes. It sends events only when you list them
  and pass `--allow-emit`.
- **Speaks the protocol itself.** Socket.IO 2, 3 and 4, over WebSocket or long polling. No dependencies: Python 3.8
  or newer, standard library only.
- **Compares users.** The same event sent by two users, the same pushed event received by two users: equal content
  is reported with the values both received as proof.
- **Checks other websites.** For sign-in by cookie, it tests whether a page on another site could open the
  connection in a visitor's browser.

![The table of namespaces and users: /admin is open without sign-in and marked red](docs/report.png)

> Use it only on systems you own or are authorised in writing to test.

## Try it in one minute

The repository contains a lab: two small Socket.IO servers with access control mistakes built in (version 4 on port
8086, version 2 on port 8087). It needs Docker and is reachable only from your machine.

```sh
git clone https://github.com/pxlsecurity/socketio-probe && cd socketio-probe
docker compose -f lab/docker-compose.yml up -d --build
python3 -m sioprobe check http://127.0.0.1:8086 --guess
```

```
  found namespace /admin (open)
  found namespace /orders (not authorised)
  found namespace /support (sign in first)
  / as anonymous: CONNECTED, received welcome x1, ticker x2
  /admin as anonymous: CONNECTED, received audit x3
  /orders as anonymous: REFUSED (not authorised)
  /support as anonymous: REFUSED (sign in first)
findings: 1 high, 0 medium, 2 low, 1 info
  [high] SIO-01 Namespaces that send data without sign-in (1)
  [low] SIO-06 Any website may connect and read answers with credentials (1)
  [low] SIO-08 Default namespace sends events without sign-in (1)
reports: sioprobe-out/report.html (open in a browser), report.md and report.json next to it
```

Then with two users and three events:

```sh
python3 -m sioprobe run lab/config.json --env-file lab/tokens.env --allow-emit
```

```
  /orders as alice: CONNECTED, received order:update x1
  /orders as bob: CONNECTED, received order:update x1
  /orders as anonymous: REFUSED (not authorised)
  /admin as anonymous: CONNECTED, received audit x3
  ...
  /support as alice from another website: CONNECTED
findings: 2 high, 2 medium, 0 low, 1 info
  [high] SIO-01 Namespaces that send data without sign-in (1)
  [high] SIO-03 Event answers given to the wrong user (3)
  [medium] SIO-04 Pushed events with the same content for different users (1)
  [medium] SIO-05 Connections from other websites accepted with the user's cookies (2)
```

SIO-03 in the report reads: `/orders alice's order 1001: bob received the same answer as alice
([].address = "12 Vitosha Blvd, Sofia"; ...)`.

Stop the lab: `docker compose -f lab/docker-compose.yml down`.

## Install

```sh
pip install git+https://github.com/pxlsecurity/socketio-probe     # gives the `sioprobe` command
# or run from a clone without installing:
python3 -m sioprobe --help
```

## Use it on a real test

**1. Find how the application signs in to Socket.IO.** Open the browser's developer tools, Network tab, filter on
`socket.io`, and reload. Look at the first requests:

| What you see | What to give `sioprobe` |
|---|---|
| A message starting `40` followed by JSON, for example `40{"token":"eyJ..."}` or `40/orders,{"token":"eyJ..."}` | `--auth '{"token":"eyJ..."}'`; the namespace is the part after `40`, up to the comma |
| A token in the address: `/socket.io/?token=eyJ...&EIO=4` | `--query token=eyJ...` |
| Only cookies | `--header 'Cookie: session=...'` |
| A path other than `/socket.io/` | `--path /that/path/` |

**2. Quick check with your own session.**

```sh
sioprobe check https://app.example.com -n /orders -n /admin --auth '{"token":"eyJ..."}' --guess
```

It connects to each namespace twice: as you and as nobody. `--guess` also tries 30 common namespace names. Socket.IO
answers "Invalid namespace" for a name that does not exist, so names can be confirmed from outside.

**3. Compare users.** Write a configuration with one entry per test user. `${NAME}` is read from the environment or
from `--env-file`, so tokens stay out of the file.

```json
{
  "url": "https://app.example.com",
  "namespaces": ["/", "/orders", "/admin"],
  "owner": "alice",
  "public": ["/"],
  "shared_events": ["ticker"],
  "identities": {
    "alice": {"auth": {"token": "${ALICE_TOKEN}"}},
    "bob":   {"auth": {"token": "${BOB_TOKEN}"}},
    "other-company": {"headers": {"Cookie": "session=${CAROL_SESSION}"}}
  },
  "emits": [
    {"name": "alice's order", "namespace": "/orders", "event": "order:get", "args": [{"id": 1001}]}
  ]
}
```

```sh
sioprobe run test.json --env-file tokens.env                 # listens only
sioprobe run test.json --env-file tokens.env --allow-emit    # also sends the events under "emits"
```

An identity can have `auth` (the JSON sent on connect), `headers` and `query`. An `anonymous` identity is added for
you. `owner` is the user whose data the events ask for: every other user's answer is compared with the owner's.

**4. Remove what is meant to be shared.** List open namespaces under `public`, broadcast events under
`shared_events`, and add `"allow": ["bob"]` to an event a colleague may call. What is left is your finding list.

## What it reports

| ID | Severity | Finding | How it is seen |
|---|---|---|---|
| SIO-01 | High | Namespaces that send data without sign-in | A connection with no sign-in data is accepted and receives events, or gets an answer to an event |
| SIO-03 | High | Event answers given to the wrong user | With `--allow-emit`: another user's answer to an event equals the owner's (or half of it) |
| SIO-02 | Medium | Namespaces that accept a connection without sign-in | Accepted, but nothing arrived while listening |
| SIO-04 | Medium | Pushed events with the same content for different users | Two signed-in users received the same event content. Check by hand |
| SIO-05 | Medium | Connections from other websites accepted with the user's cookies | A WebSocket connection with only the user's cookie and a foreign `Origin` is accepted |
| SIO-06 | Low | Any website may connect and read answers with credentials | The server allows every origin with credentials; no cookie identity was tested |
| SIO-07 | Low | Old Socket.IO server | The server speaks protocol version 3 (Socket.IO 2 or older) |
| SIO-08 | Low | Default namespace sends events without sign-in | Often intended; the first event is shown so you can decide |
| INFO-01 | Info | Server details | Protocol version, transports, largest message, namespaces found |

The report also says when a user was refused everywhere (an expired token proves nothing), and when an event's owner
got no answer (nothing to compare).

## Options

| Option | Meaning |
|---|---|
| `-n NAMESPACE` | (`check`) Namespace to test. Repeatable. Default `/`. |
| `--auth JSON`, `--header 'Name: value'`, `--query name=value` | (`check`) Your sign-in data. |
| `--env-file FILE` | (`run`) `NAME=value` lines for the `${NAME}` references. |
| `--allow-emit` | (`run`) Send the events under `emits`. Events can change data: use test data. |
| `--guess` | Try 30 common namespace names. |
| `--listen SECONDS` | How long to listen on each connection. Default 3. |
| `--path PATH` | Socket.IO path on the server. Default `/socket.io/`. |
| `--transport auto\|websocket\|polling` | Default `auto`: WebSocket when offered, long polling otherwise. |
| `--proxy URL`, `--insecure` | Send through an intercepting proxy (long polling is used, so the proxy shows every message); do not verify the TLS certificate. The certificate is checked through the proxy too: with Burp or ZAP, trust its CA or add `--insecure`. `--transport websocket` cannot be combined with `--proxy`. |
| `--pause SECONDS` | Wait between connections. Default 0.3. |
| `--no-fail` | Exit with 0 even with findings (the default is 1 for high or medium findings). |
| `-o FOLDER` | Output folder. Default `sioprobe-out`. |

## Limits

- It sees events that arrive while it listens. A namespace that pushes once an hour looks quiet in three seconds:
  raise `--listen`, or trigger the event in the application while the tool runs.
- It does not know which events a namespace handles. Read the application's JavaScript for `emit(` calls and list
  the interesting ones under `emits`.
- Binary attachments are counted but not decoded or compared.
- The servers behind a load balancer must keep a long-polling session on one machine. If long polling fails with
  "Session ID unknown", use `--transport websocket`.
- The WebSocket connection does not go through `--proxy`; with a proxy the tool uses long polling. A server that
  offers WebSocket only cannot be tested through a proxy.
  Checked with a plain HTTP proxy and an HTTP target, and with an HTTPS target through a CONNECT proxy
  (the target's certificate is verified unless `--insecure` is given).
- The cross-site check (SIO-05) needs WebSocket and a cookie in the identity. It shows that the connection is
  accepted, not what an attacker's page would then read.
- Tested against Socket.IO 4.8 and 2.5 servers in the lab and against OWASP Juice Shop (Socket.IO 3), all on Node.js. Other server implementations of the protocol have not
  been tried.
- `SAME` content is not always a finding. Shared data is normal: say so under `public`, `shared_events` or `allow`.

## Tests

```sh
python3 -m unittest discover -s tests                                 # offline, with a stand-in server
SIOPROBE_LAB=http://127.0.0.1:8086 SIOPROBE_LAB_V2=http://127.0.0.1:8087 python3 -m unittest discover -s tests
```

---

Published by [PXLSec](https://pxlsec.com/) (PXLSecurity LTD., Sofia, Bulgaria): independent penetration testing and
offensive security since 2014. Code is licensed under the [MIT licence](LICENSE). Questions: hello@pxlsec.com.
