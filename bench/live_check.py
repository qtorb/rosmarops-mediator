"""End-to-end check of witness.v1 against the real app.rosmarops.com.

Uses the integration's own code for every byte that leaves (witness.py) and for
every check (verify.py, the shipped witness_keys.json). It creates a throwaway
test installation with a fresh key, exercises the contract, verifies a real
local chain against the app's receipts and heads, and deletes the installation
at the end, whatever happens. Nothing from Home Assistant or any agent is sent.

    python3 bench/live_check.py
"""
import json
import secrets
import sys
import tempfile
import time
import urllib.error
import urllib.request
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "custom_components" / "rosmarops_witness"
pkg = types.ModuleType("rosmarops_witness")
pkg.__path__ = [str(PKG)]
sys.modules["rosmarops_witness"] = pkg
from rosmarops_witness import verify, witness as w  # noqa: E402
from rosmarops_witness.chain import Chain  # noqa: E402

KEYS_FILE = PKG / "witness_keys.json"
KEYS = w.load_keys(KEYS_FILE)
failed = 0


def step(name, ok, detail=""):
    global failed
    print(f"[{'ok' if ok else 'FAIL'}] {name}{': ' + detail if detail else ''}")
    failed += 0 if ok else 1


def post(path, body):
    req = urllib.request.Request(w.APP + path, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=w.TIMEOUT_SECONDS) as r:
            return r.status, json.loads(r.read(w.MAX_ANSWER) or b"null")
    except urllib.error.HTTPError as e:
        raw = e.read(w.MAX_ANSWER)
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, None


def ms():
    return int(time.time() * 1000)


def main():
    key, iid = w.InstallKey(), secrets.token_hex(16)
    tmp = Path(tempfile.mkdtemp())
    chain = Chain(tmp / "chain")
    log = w.ReceiptLog(tmp / "receipts.jsonl")
    print(f"test installation {iid[:8]}… (deleted at the end)")
    try:
        with urllib.request.urlopen(w.APP + "/api/v1/witness/keys", timeout=10) as r:
            served = {k["key_id"]: k["public_key"] for k in json.load(r)["keys"]}
        step("the app serves the key shipped in witness_keys.json",
             all(w.b64u(KEYS[k]) == served.get(k) for k in KEYS) and set(served) <= set(KEYS),
             ", ".join(served))

        def send(first=False, head=None, seq=None):
            body = w.head_request(key, iid, seq or chain.seq, head or chain.head,
                                  w.witness_kind(chain.kind), ms(), first=first)
            return body, *post(w.HEADS, body)

        st, ans = post(w.HEADS, w.head_request(key, iid, 1, "a" * 64, "start", ms(), first=False))
        step("first send without the installation key is refused", st == 401, str(st))

        chain.append("start", ms(), engine="live-check")
        sent, st, ans = send(first=True)
        step("start: receipt signed with the published key",
             st == 200 and w.check_receipt(ans, sent, KEYS) is None, f"HTTP {st}")
        log.keep(ans)

        time.sleep(1)
        sent, st, beat = send()
        step("beat: same head, fresh receipt", st == 200 and w.check_receipt(beat, sent, KEYS) is None
             and beat["receipt"]["received_at"] > ans["receipt"]["received_at"], f"HTTP {st}")

        for i in range(3):
            chain.append("mcp", ms(), phase="call", tool=f"live_check_{i}")
        sent, st, ans = send()
        step("new records: one head commits to all of them", st == 200 and w.check_receipt(ans, sent, KEYS) is None
             and ans["receipt"]["seq"] == 4, f"seq {ans and ans.get('receipt', {}).get('seq')}")
        log.keep(ans)

        _, st, ans = send(head="b" * 64)
        step("a different head for the same sequence is a fork", st == 409 and ans.get("error") == "fork", str(ans))
        _, st, ans = send(seq=2, head="c" * 64)
        step("an older sequence is refused as behind", st == 409 and ans.get("error") == "behind", str(ans))
        bad = w.head_request(key, iid, 5, "d" * 64, "mcp", ms(), first=False)
        bad["sig"] = w.InstallKey().sign(b"x")
        st, _ = post(w.HEADS, bad)
        step("a bad signature is refused", st == 401, str(st))
        other = w.head_request(w.InstallKey(), iid, 5, "d" * 64, "mcp", ms(), first=True)
        st, _ = post(w.HEADS, other)
        step("another key cannot take over this installation", st == 401, str(st))

        chain.append("seal", ms())
        sent, st, ans = send()
        log.keep(ans)
        st, listed = post(w.LIST, w.list_request(key, iid, 0, ms()))
        heads = [h["seq"] for h in (listed or {}).get("heads", [])]
        step("list: the app holds one row per new head, beats are not rows", st == 200 and heads == [1, 4, 5]
             and listed.get("last_beat_at"), f"seqs {heads}")
        st, _ = post(w.LIST, w.list_request(key, iid, 0, ms() - 3_600_000))
        step("a stale list request is refused", st == 401, str(st))

        (tmp / "heads.json").write_text(json.dumps(listed))
        summary, hashes = verify.check_chain(tmp / "chain")
        rec = verify.check_receipts(tmp / "receipts.jsonl", KEYS_FILE, iid, hashes)
        cmp = verify.compare_heads(listed, hashes)
        step("verify: chain, receipts and heads agree", not summary["problems"] and not rec["problems"]
             and rec["good"] == 3 and not cmp["differ"] and not cmp["missing_locally"],
             f"{rec['good']} receipts good, app time {rec['latest_app_time']}")
    finally:
        st, ans = post(w.DELETE, w.delete_request(key, iid, ms()))
        step("delete: the app removes the test installation", st == 200, str(ans))
        st, _ = post(w.LIST, w.list_request(key, iid, 0, ms()))
        step("after delete the app no longer knows it", st == 404, str(st))
    return failed


if __name__ == "__main__":
    sys.exit(main())
