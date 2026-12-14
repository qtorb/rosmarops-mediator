"""Bench check of the witness sender against app_stub.py (a stand-in for
app.rosmarops.com following witness.v1). Runs on the bench host: it drives the
bench laptop and the stub's container with `docker exec`.

Bench set-up (see README in this folder): app.rosmarops.com resolves to the
stub, the stub's test certificate is signed by a bench CA added to the test
Home Assistant's trust store, and the bench copy of the integration has
WITNESS_ENABLED = True and the TEST witness key of the contract vectors. The
product code is not changed: same fixed host, same TLS verification.

    python3 witness_e2e.py
"""
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

RUN = Path("/home/claude/cto87/run")
CHAIN = RUN / "ha/rosmarops_witness/chain"
RECEIPTS = RUN / "ha/rosmarops_witness/receipts.jsonl"
KEYS = RUN / "ha/custom_components/rosmarops_witness/witness_keys.json"
VERIFY = Path(__file__).resolve().parent.parent / "custom_components/rosmarops_witness/verify.py"
failed = 0


def step(name, ok, detail=""):
    global failed
    print(f"[{'ok' if ok else 'FAIL'}] {name}{': ' + detail if detail else ''}")
    failed += 0 if ok else 1


def laptop(code: str) -> str:
    pre = "import sys, json, asyncio; sys.path.insert(0, '/data'); from e2e import *; o = owner_token()\n"
    return subprocess.run(["docker", "exec", "laptop", "python3", "-c", pre + code],
                          capture_output=True, text=True, timeout=300).stdout.strip()


def stub_state() -> dict:
    out = subprocess.run(["docker", "exec", "witness", "python3", "-c",
                          "import urllib.request,ssl;print(urllib.request.urlopen('https://127.0.0.1/_bench/state',"
                          "context=ssl._create_unverified_context()).read().decode())"],
                         capture_output=True, text=True, timeout=30).stdout
    return json.loads(out)


def stub(action: str):
    if action == "stop":
        subprocess.run(["docker", "exec", "witness", "pkill", "-f", "app_stub.py"])
    else:
        subprocess.run(["docker", "exec", "-d", "witness", "python3", "/data/app_stub.py",
                        "/data/app.pem", "/data/app.key", "443"])
    time.sleep(2)


def verify_action() -> dict:
    return json.loads(laptop("print(json.dumps(http('POST', '/api/services/rosmarops_witness/verify?"
                             "return_response', {}, token=o)[1]['service_response']))"))


def mcp_calls(n=3) -> str:
    return laptop(f"""
e = http('GET', '/api/config/config_entries/entry?domain=rosmarops_witness', token=o)[1][0]['entry_id']
_, f = http('POST', '/api/config/config_entries/options/flow', {{'handler': e}}, token=o)
_, f = http('POST', f"/api/config/config_entries/options/flow/{{f['flow_id']}}", {{'next_step_id': 'add_agent'}}, token=o)
_, f = http('POST', f"/api/config/config_entries/options/flow/{{f['flow_id']}}", {{'name': 'witness-e2e'}}, token=o)
key = f['description_placeholders']['key']
http('POST', f"/api/config/config_entries/options/flow/{{f['flow_id']}}", {{}}, token=o)
tools, errs = asyncio.run(mcp_session(headers={{'Authorization': f'Bearer {{key}}'}}, calls=[('GetLiveContext', {{}})] * {n}))
print('calls ok' if errs == [False] * {n} else f'errors {{errs}}')
""")


def local_seq() -> int:
    last = sorted(CHAIN.glob("*.jsonl"))[-1].read_text().splitlines()[-1]
    return json.loads(last)["seq"]


def main():
    s = stub_state()
    iid = next(iter(s["installs"]))
    step("the installation introduced itself", bool(s["installs"][iid]["key"]), f"id {iid[:8]}…")
    fields = {tuple(r["body_keys"]) for r in s["requests"]}
    allowed = {"v", "install_id", "install_key", "seq", "head", "kind", "mediator_time", "sig"}
    step("only the rule 6 fields leave", all(set(f) <= allowed for f in fields), str(sorted(fields)))

    # W1: calls advance the witness within one beat.
    mcp_calls()
    time.sleep(12)
    s = stub_state()
    step("the witness follows the chain within a beat", s["installs"][iid]["latest_seq"] == local_seq(),
         f"witness {s['installs'][iid]['latest_seq']}, local {local_seq()}")
    beat1 = s["installs"][iid]["last_beat_at"]
    time.sleep(11)
    step("beats arrive with no new rows", stub_state()["installs"][iid]["last_beat_at"] > beat1)

    # W2: verify inside Home Assistant, against receipts and the app's heads.
    v = verify_action()
    step("verify: chain, receipts and the app's heads", v["ok"] and v["witness"] == "reached"
         and v["receipts"]["problems"] == [] and v["heads"]["differ"] == [],
         f"{v['receipts']['good']} receipts good, app time {v['receipts']['latest_app_time']}, "
         f"{v['heads']['app_heads']} heads at the app")

    # W3: a consistent rewrite of the local chain is caught by the witness.
    tmp = Path(tempfile.mkdtemp())
    shutil.copytree(CHAIN, tmp / "chain")
    shutil.copy(RECEIPTS, tmp / "receipts.jsonl")
    heads = {"heads": stub_state()["heads"][iid]}
    (tmp / "heads.json").write_text(json.dumps(heads))
    seg = sorted((tmp / "chain").glob("*.jsonl"))[-1]
    recs = [json.loads(line) for line in seg.read_text().splitlines()]
    sys.path.insert(0, str(VERIFY.parent))
    import verify  # noqa: E402
    target = next(i for i, r in enumerate(recs) if r.get("tool"))
    recs[target]["tool"] = "homeassistant__HassTurnOff"  # history changed...
    prev = recs[target - 1]["hash"] if target else recs[target]["prev"]
    for r in recs[target:]:                                # ...and every hash after it recomputed
        r["prev"], r["hash"] = prev, None
        r.pop("hash")
        r["hash"] = verify.record_hash(r)
        prev = r["hash"]
    seg.write_text("".join(json.dumps(r) + "\n" for r in recs))
    out = subprocess.run([sys.executable, str(VERIFY), str(tmp / "chain"), "--receipts", str(tmp / "receipts.jsonl"),
                          "--keys", str(KEYS), "--heads", str(tmp / "heads.json"), "--install-id", iid],
                         capture_output=True, text=True)
    r = json.loads(out.stdout)
    step("rewritten copy: the chain alone looks fine", r["chain"]["problems"] == [])
    step("rewritten copy: the witness shows it", out.returncode == 1 and r["heads"]["differ"] != []
         and any(p["code"] == "head_differs" for p in r["receipts"]["problems"]),
         f"{len(r['heads']['differ'])} heads differ from seq {r['heads']['differ'][0]}")
    shutil.rmtree(tmp)

    # W4: the witness down does not stop the mediator; it catches up after.
    stub("stop")
    out = mcp_calls(2)
    step("witness down: calls still work", out == "calls ok", out)
    stub("start")  # the stub is in memory: it comes back empty, like a reset app
    time.sleep(25)  # one beat to learn the app forgot it, one to introduce itself
    s = stub_state()
    step("witness back: the sender introduces itself again and catches up",
         iid in s["installs"] and s["installs"][iid]["latest_seq"] == local_seq(),
         f"witness {s['installs'].get(iid, {}).get('latest_seq')}, local {local_seq()}")

    # W5: seal on unload, start on load.
    laptop("e = http('GET', '/api/config/config_entries/entry?domain=rosmarops_witness', token=o)[1][0]['entry_id']\n"
           "print(http('POST', f'/api/config/config_entries/entry/{e}/reload', {}, token=o)[0])")
    time.sleep(3)
    kinds = [h["kind"] for h in stub_state()["heads"][iid][-2:]]
    step("reload: seal then start reach the witness", kinds == ["seal", "start"], str(kinds))

    # W6: «Delete the local record» also deletes the heads at the app.
    before = len(stub_state()["heads"][iid])
    laptop("e = http('GET', '/api/config/config_entries/entry?domain=rosmarops_witness', token=o)[1][0]['entry_id']\n"
           "_, f = http('POST', '/api/config/config_entries/options/flow', {'handler': e}, token=o)\n"
           "_, f = http('POST', f'/api/config/config_entries/options/flow/{f[\"flow_id\"]}', {'next_step_id': 'delete_chain'}, token=o)\n"
           "print(http('POST', f'/api/config/config_entries/options/flow/{f[\"flow_id\"]}', {'confirm': True}, token=o)[1]['type'])")
    time.sleep(12)
    s = stub_state()
    after = s["heads"].get(iid, [])
    step("delete: the app forgot the old heads, the new chain starts at 1",
         after and after[0]["seq"] == 1 and len(after) < before and local_seq() == after[-1]["seq"],
         f"{before} heads before, {len(after)} after, first seq {after[0]['seq'] if after else None}")
    v = verify_action()
    step("verify after delete", v["ok"], f"{v['chain']['records']} records")
    return failed


if __name__ == "__main__":
    sys.exit(main())
