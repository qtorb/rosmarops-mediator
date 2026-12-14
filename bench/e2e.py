"""End-to-end check of the mediator in the CTO-87 bench (test Home Assistant
2026.12.2, demo devices, no real accounts). Runs from the bench laptop.

    python3 e2e.py            # needs /data/secrets.json (owner_pw) from the bench

Each step prints one line: what was checked and what came back. No token,
key or password is printed.
"""

import asyncio
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import httpx
from mcp import ClientSession
from mcp.client.auth import OAuthClientProvider, TokenStorage
from mcp.client.streamable_http import streamablehttp_client
from mcp.shared.auth import OAuthClientMetadata

HA = "http://ha.home.test:8123"
URL = f"{HA}/api/rosmarops_witness/mcp"
OWNER_PW = json.load(open("/data/secrets.json"))["owner_pw"]


def http(method, path, body=None, token=None, form=False):
    data, headers = None, {}
    if body is not None:
        data = (urllib.parse.urlencode(body) if form else json.dumps(body)).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    r = urllib.request.Request(HA + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw and raw[:1] in b"{[" else raw)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers)


def owner_token():
    cid = "http://admin.home.test/"
    _, f = http("POST", "/auth/login_flow", {"client_id": cid, "handler": ["homeassistant", None],
                                             "redirect_uri": cid})
    _, r = http("POST", f"/auth/login_flow/{f['flow_id']}",
                {"client_id": cid, "username": "owner", "password": OWNER_PW})
    _, t = http("POST", "/auth/token", {"grant_type": "authorization_code", "code": r["result"],
                                        "client_id": cid}, form=True)
    return t["access_token"]


def step(name, ok, detail=""):
    print(f"[{'ok' if ok else 'FAIL'}] {name}{': ' + detail if detail else ''}")
    if not ok:
        step.failed += 1


step.failed = 0


async def mcp_session(headers=None, auth=None, calls=()):
    async with streamablehttp_client(URL, headers=headers, auth=auth) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            tools = [t.name for t in (await s.list_tools()).tools]
            out = []
            for name, args in calls:
                # Home Assistant prefixes tool names (homeassistant__GetLiveContext).
                name = next((t for t in tools if t.split("__")[-1] == name), name)
                res = await s.call_tool(name, args)
                out.append(res.isError)
            return tools, out


class Mem(TokenStorage):
    def __init__(self):
        self.t = self.c = None

    async def get_tokens(self):
        return self.t

    async def set_tokens(self, t):
        self.t = t

    async def get_client_info(self):
        return self.c

    async def set_client_info(self, c):
        self.c = c


def main():
    owner = owner_token()

    # 1. Set up the integration as the administrator would.
    _, entries = http("GET", "/api/config/config_entries/entry?domain=rosmarops_witness", token=owner)
    if not entries:
        _, f = http("POST", "/api/config/config_entries/flow", {"handler": "rosmarops_witness"}, token=owner)
        _, f = http("POST", f"/api/config/config_entries/flow/{f['flow_id']}", {}, token=owner)
        step("set up", f.get("type") == "create_entry", f.get("type"))
        _, entries = http("GET", "/api/config/config_entries/entry?domain=rosmarops_witness", token=owner)
    entry = entries[0]["entry_id"]
    step("entry loaded", entries[0]["state"] == "loaded", entries[0]["state"])

    # 2. Add an agent with a key; it is shown once.
    _, f = http("POST", "/api/config/config_entries/options/flow", {"handler": entry}, token=owner)
    _, f = http("POST", f"/api/config/config_entries/options/flow/{f['flow_id']}",
                {"next_step_id": "add_agent"}, token=owner)
    _, f = http("POST", f"/api/config/config_entries/options/flow/{f['flow_id']}",
                {"name": "bench-key-agent"}, token=owner)
    key = f["description_placeholders"]["key"]
    _, f = http("POST", f"/api/config/config_entries/options/flow/{f['flow_id']}", {}, token=owner)
    step("agent key created and shown once", f.get("type") == "create_entry" and len(key) >= 40)

    # 3. The key works for MCP, through the mediator.
    tools, errs = asyncio.run(mcp_session(
        headers={"Authorization": f"Bearer {key}"},
        calls=[("GetLiveContext", {}),
               ("HassTurnOn", {"name": "Kitchen Lights", "brightness": 80, "note": "BENCH-SECRET-1"})]))
    step("MCP with the agent key", "homeassistant__GetLiveContext" in tools and errs == [False, False],
         f"{len(tools)} tools, errors {errs}")

    # 4. The key opens nothing else in Home Assistant.
    codes = [http(m, p, b, token=key)[0] for m, p, b in (
        ("GET", "/api/", None), ("GET", "/api/states", None),
        ("POST", "/api/services/lock/unlock", {"entity_id": "lock.front_door"}),
        ("POST", "/api/mcp/assist", {"jsonrpc": "2.0", "id": 1, "method": "ping"}))]
    step("key refused by the rest of Home Assistant", codes == [401] * 4, str(codes))

    # 5. The attempt limit: 10 bad keys, then 429; the good key still passes.
    seq = [http("POST", "/api/rosmarops_witness/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                token=f"bad-{i}")[0] for i in range(12)]
    good = asyncio.run(mcp_session(headers={"Authorization": f"Bearer {key}"}))[0] != []
    after = http("POST", "/api/rosmarops_witness/mcp", {}, token="bad-again")[0]
    step("attempt limit", seq == [401] * 10 + [429] * 2 and good and after == 429,
         f"{seq.count(401)}x401 {seq.count(429)}x429, good key {'200' if good else 'refused'}, bad again {after}")

    # 6. OAuth sign-in with the official SDK; the person approves in Home Assistant.
    got, shown = {}, {}

    async def redirect(auth_url):
        async with httpx.AsyncClient(follow_redirects=False) as c:
            page = await c.get(auth_url)
            m = re.search(r"<b>([A-Z0-9]{4}-[A-Z0-9]{4})</b>", page.text)
            shown["code"] = m.group(1) if m else None
            wait = re.search(r'url=([^"]+)"', page.text).group(1).replace("&amp;", "&")
            approver = threading.Thread(target=person_approves, args=(owner, shown))
            approver.start()
            for _ in range(40):
                r = await c.get(HA + wait)
                if r.status_code == 302:
                    q = urllib.parse.parse_qs(urllib.parse.urlparse(r.headers["location"]).query)
                    got["code"], got["state"] = q["code"][0], q.get("state", [None])[0]
                    break
                await asyncio.sleep(0.5)
            approver.join()

    async def callback():
        return got["code"], got["state"]

    auth = OAuthClientProvider(URL, OAuthClientMetadata(
        client_name="claude-code-bench", redirect_uris=["http://127.0.0.1:33418/callback"],
        grant_types=["authorization_code", "refresh_token"], response_types=["code"],
        token_endpoint_auth_method="none"), Mem(), redirect, callback)
    tools, errs = asyncio.run(mcp_session(auth=auth, calls=[("GetLiveContext", {})]))
    step("OAuth sign-in approved in Home Assistant, then MCP", errs == [False] and shown.get("matched"),
         f"code on page and in Home Assistant {'match' if shown.get('matched') else 'differ'}")

    # 7. verify, as a Home Assistant action.
    _, v = http("POST", "/api/services/rosmarops_witness/verify?return_response", {}, token=owner)
    chain = v["service_response"]["chain"]
    step("verify (action)", v["service_response"]["ok"], f"{chain['records']} records, problems {chain['problems']}")

    # 8. The chain keeps only what rule 4 allows.
    status, _ = http("GET", "/api/", token=owner)
    print("chain checks run on the Home Assistant side (see chain_check.sh)")
    return step.failed


def person_approves(owner, shown):
    """The administrator opens Settings > Repairs and approves the request."""
    for _ in range(20):
        issues = asyncio.run(ws(owner, {"type": "repairs/list_issues"}))[0]["result"]["issues"]
        mine = [i for i in issues if i["domain"] == "rosmarops_witness" and i["issue_id"].startswith("approve_")
                and not i.get("dismissed_version")]
        if mine:
            break
        time.sleep(0.3)
    issue = mine[0]
    shown["matched"] = issue["translation_placeholders"]["code"] == shown.get("code")
    _, f = http("POST", "/api/repairs/issues/fix", {"handler": "rosmarops_witness",
                                                    "issue_id": issue["issue_id"]}, token=owner)
    http("POST", f"/api/repairs/issues/fix/{f['flow_id']}", {"next_step_id": "approve"}, token=owner)


async def _ws(token, *msgs):
    import websockets
    async with websockets.connect(HA.replace("http", "ws") + "/api/websocket") as w:
        await w.recv()
        await w.send(json.dumps({"type": "auth", "access_token": token}))
        await w.recv()
        out = []
        for i, m in enumerate(msgs, 1):
            await w.send(json.dumps({"id": i, **m}))
            while True:
                r = json.loads(await w.recv())
                if r.get("id") == i:
                    out.append(r)
                    break
        return out


def ws(token, *msgs):
    return _ws(token, *msgs)


if __name__ == "__main__":
    raise SystemExit(main())
