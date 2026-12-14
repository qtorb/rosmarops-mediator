"""A stand-in for app.rosmarops.com's witness.v1, for the bench only.

It follows the contract (qtorb/rosmarops-vigil
docs/research/2026-12-14-cto-88-testigo-witness-v1.md) so the mediator's sender
can be tested before BA-135 exists. It signs with the TEST witness key of the
contract vectors (seed 32 x 0x02), never a real key. In-memory; HTTPS with a
bench certificate for app.rosmarops.com.

    python3 app_stub.py <cert.pem> <key.pem> [port]
"""
import hashlib
import json
import re
import sys
import time

from aiohttp import web
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
import base64
import ssl

KEY = Ed25519PrivateKey.from_private_bytes(bytes([2]) * 32)  # TEST ONLY
PUB = KEY.public_key().public_bytes_raw()
KEY_ID = hashlib.sha256(PUB).hexdigest()[:16]
installs, heads, log = {}, {}, []


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def msg(kind, *f):
    return (f"rosmarops-witness-v1/{kind}\n" + "\n".join(str(x) for x in f)).encode()


def good_sig(pub, sig, data):
    try:
        Ed25519PublicKey.from_public_bytes(unb64u(pub)).verify(unb64u(sig), data)
        return True
    except Exception:  # noqa: BLE001
        return False


def now():
    return int(time.time() * 1000)


async def post_heads(req):
    raw = await req.content.read(4097)
    if len(raw) > 4096:
        return web.json_response({"error": "too_large"}, status=413)
    b = json.loads(raw)
    log.append({"t": now(), "body_keys": sorted(b)})
    if not (re.fullmatch(r"[0-9a-f]{32}", str(b.get("install_id"))) and re.fullmatch(r"[0-9a-f]{64}", str(b.get("head")))
            and isinstance(b.get("seq"), int) and 1 <= b["seq"] <= 2**53 and b.get("kind") in ("start", "seal", "mcp")
            and isinstance(b.get("mediator_time"), int)):
        return web.json_response({"error": "invalid"}, status=400)
    iid = b["install_id"]
    inst = installs.get(iid)
    key = inst["key"] if inst else b.get("install_key")
    if not key or (inst and b.get("install_key") not in (None, inst["key"])):
        return web.json_response({"error": "unauthorized"}, status=401)
    if not good_sig(key, b.get("sig", ""), msg("head", iid, b["seq"], b["head"], b["kind"], b["mediator_time"])):
        return web.json_response({"error": "unauthorized"}, status=401)
    if not inst:
        inst = installs[iid] = {"key": key, "latest_seq": 0, "latest_head": None, "last_beat_at": None}
        heads[iid] = []
    t = now()
    if b["seq"] < inst["latest_seq"]:
        return web.json_response({"error": "behind", "latest_seq": inst["latest_seq"]}, status=409)
    if b["seq"] == inst["latest_seq"]:
        if b["head"] != inst["latest_head"]:
            return web.json_response({"error": "fork"}, status=409)
        inst["last_beat_at"] = t
    else:
        inst.update(latest_seq=b["seq"], latest_head=b["head"])
        heads[iid].append({"seq": b["seq"], "head": b["head"], "kind": b["kind"],
                           "mediator_time": b["mediator_time"], "received_at": t})
    r = {"v": 1, "install_id": iid, "seq": b["seq"], "head": b["head"], "kind": b["kind"],
         "mediator_time": b["mediator_time"], "received_at": t, "key_id": KEY_ID}
    sig = KEY.sign(msg("receipt", iid, r["seq"], r["head"], r["kind"], r["mediator_time"], t, KEY_ID))
    return web.json_response({"receipt": r, "sig": b64u(sig)})


def _signed(b, kind, *fields):
    inst = installs.get(b.get("install_id"))
    if inst is None:
        return None, web.json_response({"error": "unknown"}, status=404)
    if abs(now() - int(b.get("now", 0))) > 600_000 or not good_sig(inst["key"], b.get("sig", ""), msg(kind, *fields)):
        return None, web.json_response({"error": "unauthorized"}, status=401)
    return inst, None


async def post_list(req):
    b = await req.json()
    inst, err = _signed(b, "list", b.get("install_id"), b.get("since_seq"), b.get("now"))
    if err:
        return err
    rows = [h for h in heads[b["install_id"]] if h["seq"] >= int(b["since_seq"])]
    return web.json_response({"heads": rows[:5000], "last_beat_at": inst["last_beat_at"], "more": len(rows) > 5000})


async def post_delete(req):
    b = await req.json()
    _, err = _signed(b, "delete", b.get("install_id"), b.get("now"))
    if err:
        return err
    n = len(heads.pop(b["install_id"], []))
    installs.pop(b["install_id"], None)
    return web.json_response({"deleted": n})


async def get_keys(req):
    return web.json_response({"keys": [{"key_id": KEY_ID, "alg": "Ed25519", "public_key": b64u(PUB),
                                        "valid_from": 0, "valid_to": None}]})


async def tamper(req):
    """Bench only: what the witness holds, and a way to see what arrived."""
    return web.json_response({"installs": installs, "heads": heads, "requests": log[-50:]})


app = web.Application()
app.add_routes([web.post("/api/v1/witness/heads", post_heads), web.post("/api/v1/witness/heads/list", post_list),
                web.post("/api/v1/witness/delete", post_delete), web.get("/api/v1/witness/keys", get_keys),
                web.get("/_bench/state", tamper)])
ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
web.run_app(app, port=int(sys.argv[3]) if len(sys.argv) > 3 else 443, ssl_context=ctx, print=None)
