"""Markdown, JSON and HTML reports."""

import html
import json

SEVERITIES = ["critical", "high", "medium", "low", "info"]


def counts(findings):
    return {sev: sum(1 for f in findings if f["severity"] == sev) for sev in SEVERITIES}


def _cell_text(cell):
    if cell["state"] == "CONNECTED":
        events = ", ".join(f"{name} x{e['count']}" for name, e in cell["events"].items())
        return "CONNECTED", events or "no events"
    return cell["state"], cell["reason"][:80]


def _method(result):
    return (f"Method: one connection per namespace and identity, listening for {result['listen']:g} seconds each. "
            + ("The events listed in the configuration were sent." if result["emits_sent"] else "No events were sent.")
            + f" About {result['requests']} requests in total.")


def to_json(result, findings, notes, version):
    return json.dumps({"tool": "socketio-probe", "version": version, "collected": result["collected"],
                       "target": result["url"] + result["path"], "summary": counts(findings), "findings": findings,
                       "notes": notes, "server": result["server"], "matrix": result["matrix"],
                       "cross_site": result["cross_site"]}, indent=2, ensure_ascii=False)


def to_markdown(result, findings, notes):
    names = result["identities"]
    out = ["# Socket.IO access review", "", f"- Server: `{result['url']}{result['path']}`",
           f"- Collected: {result['collected']}", "- " + _method(result), "",
           "## Who can connect where", "", "| Namespace | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for namespace, row in result["matrix"].items():
        cells = []
        for name in names:
            state, detail = _cell_text(row[name])
            cells.append(f"**{state}**<br>{detail}" if detail else f"**{state}**")
        out.append(f"| `{namespace}` | " + " | ".join(cells) + " |")
    if result["emits_sent"] and result["emits"]:
        out += ["", "## Events sent", "", "| Event | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
        for emit in result["emits"]:
            cells = []
            for name in names:
                answer = next((row[name]["emits"].get(emit) for row in result["matrix"].values()
                               if emit in row[name]["emits"]), None)
                cells.append("not sent" if answer is None else
                             f"answered ({len(json.dumps(answer['data']))} bytes)" if answer["answered"] else "no answer")
            out.append(f"| {emit} | " + " | ".join(cells) + " |")
    out += ["", "## Findings", ""]
    for f in findings:
        out += [f"### {f['id']} {f['title']}", "", f"**Severity:** {f['severity'].capitalize()}", "",
                f"**Why it matters:** {f['why']}", "", f"**What to do:** {f['fix']}", ""]
        out += [f"- `{item}`" for item in f["items"]] + [""]
    if notes:
        out += ["## Notes", ""] + [f"- {note}" for note in notes] + [""]
    return "\n".join(out)


_CSS = """
:root{--bg:#fff;--fg:#16181d;--muted:#5d6470;--line:#d9dde3;--card:#f6f7f9;--open:#ffd9d6;--openfg:#8c1d18;
--ok:#d8f1dd;--refused:#eceff3;--error:#ecdcf5;--critical:#b3261e;--high:#d9622b;--medium:#b98900;--low:#2f6fb3;
--info:#6b7280}
@media (prefers-color-scheme:dark){:root{--bg:#14161a;--fg:#e8eaee;--muted:#9aa2ae;--line:#2c313a;--card:#1c1f25;
--open:#7a2622;--openfg:#ffd9d6;--ok:#1d4a2a;--refused:#262b33;--error:#46285a;--critical:#f2675d;--high:#f08a55;
--medium:#e0b33a;--low:#6aa7e8;--info:#9aa2ae}}
*{box-sizing:border-box}body{background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif;margin:0;
padding:24px 16px}main{max-width:1100px;margin:auto}h1{margin:0 0 4px}h2{margin:30px 0 12px}
p.sub{color:var(--muted);margin:0 0 20px}.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%}
th,td{border:1px solid var(--line);padding:7px 10px;text-align:left;vertical-align:top}
th{font-size:13px;color:var(--muted)}td{font-weight:600;font-size:13px}td small{display:block;font-weight:400;
font-size:12px;color:var(--muted);overflow-wrap:anywhere}td.ns{font:14px ui-monospace,SFMono-Regular,Menlo,monospace}
.OPEN{background:var(--open);color:var(--openfg)}.OPEN small{color:var(--openfg)}.CONNECTED{background:var(--ok)}
.REFUSED{background:var(--refused)}.ERROR{background:var(--error)}
.legend{color:var(--muted);font-size:13px;line-height:2}.legend span{padding:2px 7px;border-radius:4px;font-weight:600;
color:var(--fg)}.legend span.OPEN{color:var(--openfg)}
details{border:1px solid var(--line);border-left:5px solid var(--line);border-radius:6px;margin:0 0 10px;background:var(--card)}
details.f-high{border-left-color:var(--high)}details.f-medium{border-left-color:var(--medium)}
details.f-low{border-left-color:var(--low)}details.f-info{border-left-color:var(--info)}
summary{cursor:pointer;padding:10px 14px;font-weight:600}.body{padding:0 14px 12px}.body p{margin:6px 0}
.sev{font-weight:700}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.info{color:var(--info)}
code{font:13px ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}ul{margin:6px 0;padding-left:20px}
"""


def to_html(result, findings, notes, public=()):
    esc = html.escape
    names = result["identities"]
    real = sum(1 for f in findings if f["severity"] != "info")
    out = ["<!doctype html><html lang='en'><head><meta charset='utf-8'>",
           "<meta name='viewport' content='width=device-width,initial-scale=1'>",
           f"<title>Socket.IO access review</title><style>{_CSS}</style></head><body><main>",
           "<h1>Socket.IO access review</h1>",
           f"<p class='sub'><code>{esc(result['url'] + result['path'])}</code> &middot; <b>{real} finding(s)</b> &middot; "
           f"{esc(result['collected'])}<br>{esc(_method(result))}</p>",
           "<h2>Who can connect where</h2><div class='wrap'><table><thead><tr><th>Namespace</th>"]
    out += [f"<th>{esc(n)}</th>" for n in names] + ["</tr></thead><tbody>"]
    for namespace, row in result["matrix"].items():
        out.append(f"<tr><td class='ns'>{esc(namespace)}</td>")
        for name in names:
            state, detail = _cell_text(row[name])
            css = state
            if state == "CONNECTED" and name == "anonymous" and namespace not in public and (
                    namespace != "/" or row[name]["events"]):
                css = "OPEN"
            out.append(f"<td class='{css}'>{state}<small>{esc(detail)}</small></td>")
        out.append("</tr>")
    out.append("</tbody></table></div><p class='legend'><span class='OPEN'>CONNECTED</span> without sign-in, on a "
               "namespace not listed as public. <span class='CONNECTED'>CONNECTED</span> accepted. "
               "<span class='REFUSED'>REFUSED</span> the server said no. <span class='ERROR'>ERROR</span> network or "
               "protocol error.</p>")
    out.append("<h2>Findings</h2>")
    for f in findings:
        opened = " open" if f["severity"] in ("critical", "high") else ""
        items = "".join(f"<li><code>{esc(i)}</code></li>" for i in f["items"])
        out.append(f"<details class='f-{f['severity']}'{opened}><summary><span class='sev {f['severity']}'>"
                   f"{f['severity'].capitalize()}</span> &middot; {f['id']} {esc(f['title'])}</summary><div class='body'>"
                   f"<p><b>Why it matters:</b> {esc(f['why'])}</p><p><b>What to do:</b> {esc(f['fix'])}</p>"
                   f"<ul>{items}</ul></div></details>")
    if notes:
        out.append("<h2>Notes</h2><ul>" + "".join(f"<li>{esc(n)}</li>" for n in notes) + "</ul>")
    out.append("</main></body></html>")
    return "".join(out)
