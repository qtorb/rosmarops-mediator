"""Two more bench checks, run from the bench laptop after e2e.py.

    python3 failclosed_latency.py latency     # 30 reads direct vs through the mediator
    python3 failclosed_latency.py failclosed  # while the chain cannot be written

For `failclosed`, the bench breaks the chain on the Home Assistant side first
(today's chain file replaced by a folder), and restores it after.
"""
import asyncio
import statistics
import sys
import time

sys.path.insert(0, "/data")
from e2e import ClientSession, URL, http, owner_token, streamablehttp_client  # noqa: E402

owner = owner_token()


def new_key(name):
    _, entries = http("GET", "/api/config/config_entries/entry?domain=rosmarops_witness", token=owner)
    _, f = http("POST", "/api/config/config_entries/options/flow", {"handler": entries[0]["entry_id"]}, token=owner)
    _, f = http("POST", f"/api/config/config_entries/options/flow/{f['flow_id']}", {"next_step_id": "add_agent"}, token=owner)
    _, f = http("POST", f"/api/config/config_entries/options/flow/{f['flow_id']}", {"name": name}, token=owner)
    key = f["description_placeholders"]["key"]
    http("POST", f"/api/config/config_entries/options/flow/{f['flow_id']}", {}, token=owner)
    return key


async def timed(url, token, n=30):
    async with streamablehttp_client(url, headers={"Authorization": f"Bearer {token}"}) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            out = []
            for _ in range(n):
                t0 = time.perf_counter()
                res = await s.call_tool("homeassistant__GetLiveContext", {})
                out.append((time.perf_counter() - t0) * 1000)
                assert not res.isError
            return out


def light_state():
    return http("GET", "/api/states/light.kitchen_lights", token=owner)[1]["state"]


if sys.argv[1] == "latency":
    key = new_key("latency")
    direct = asyncio.run(timed("http://ha.home.test:8123/api/mcp/assist", open("/data/agent-user.token").read().strip()))
    med = asyncio.run(timed(URL, key))
    for name, xs in (("direct, Agent user token", direct), ("through the mediator", med)):
        xs = sorted(xs)
        print(f"{name}: median {statistics.median(xs):.1f} ms, p90 {xs[int(len(xs) * 0.9)]:.1f} ms")
elif sys.argv[1] == "key":
    print(new_key("failclosed"), file=open("/data/failclosed.key", "w"))
elif sys.argv[1] == "failclosed":
    key = open("/data/failclosed.key").read().strip()
    http("POST", "/api/services/light/turn_off", {"entity_id": "light.kitchen_lights"}, token=owner)
    before = light_state()
    body = {"jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {"name": "homeassistant__HassTurnOn", "arguments": {"name": "Kitchen Lights"}}}
    st, _ = http("POST", "/api/rosmarops_witness/mcp", body, token=key)
    time.sleep(1)
    print(f"call while the chain cannot be written: HTTP {st}; light before {before}, after {light_state()}")
