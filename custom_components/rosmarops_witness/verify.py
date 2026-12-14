"""verify: check the local chain, and the witness receipts when there are any.

Self-contained, Python standard library only, so anyone can run it on a copy
of the chain without Home Assistant:

    python3 verify.py <chain folder> [--receipts receipts.jsonl] [--keys witness-keys.json]
                      [--heads heads.json]

What it says (rule "verificable"):
- whether every kept record matches its hash and links to the one before;
- where the kept part starts (after pruning) and where it ends;
- for each witness receipt: whether the signature is good with the published
  public key, whether the head matches the local record at that sequence, and
  the time the app gives;
- against the heads downloaded from the app: what is missing on either side
  and what does not match.

Exit code 0 only if nothing is wrong. The output is JSON (codes, no prose):
the integration turns the codes into text from its catalog.

Ed25519 verification is implemented here from RFC 8032 §5.1.7 (verification
only, no secret keys), because the standard library has none.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

GENESIS = "0" * 64
RECEIPT_DOMAIN = b"rosmarops-witness-v1/receipt\n"


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def record_hash(rec: dict) -> str:
    return hashlib.sha256(canonical({k: v for k, v in rec.items() if k != "hash"})).hexdigest()


# ---------------- Ed25519 verification (RFC 8032) ----------------
_p = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_d = -121665 * pow(121666, _p - 2, _p) % _p
_I = pow(2, (_p - 1) // 4, _p)


def _xrecover(y, sign):
    xx = (y * y - 1) * pow(_d * y * y + 1, _p - 2, _p) % _p
    x = pow(xx, (_p + 3) // 8, _p)
    if (x * x - xx) % _p:
        x = x * _I % _p
    if (x * x - xx) % _p:
        return None
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = _p - x
    return x


def _decode_point(b: bytes):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= _p:
        return None
    x = _xrecover(y, sign)
    return None if x is None else (x, y, 1, x * y % _p)


def _add(P, Q):
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = (y1 - x1) * (y2 - x2) % _p
    b = (y1 + x1) * (y2 + x2) % _p
    c = 2 * t1 * t2 * _d % _p
    dd = 2 * z1 * z2 % _p
    e, f, g, h = b - a, dd - c, dd + c, b + a
    return (e * f % _p, g * h % _p, f * g % _p, e * h % _p)


def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _eq(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % _p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % _p == 0


_By = 4 * pow(5, _p - 2, _p) % _p
_B = (_xrecover(_By, 0), _By, 1, _xrecover(_By, 0) * _By % _p)


def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(sig) != 64:
        return False
    A, R = _decode_point(pub), _decode_point(sig[:32])
    if A is None or R is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _L
    return _eq(_mul(s, _B), _add(R, _mul(k, A)))


def b64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def receipt_message(r: dict) -> bytes:
    """The exact bytes the witness signs (witness.v1 contract, §3)."""
    return RECEIPT_DOMAIN + "\n".join(str(r[k]) for k in (
        "install_id", "seq", "head", "kind", "mediator_time", "received_at", "key_id")).encode()


# ---------------- the checks ----------------
def check_chain(folder: Path) -> tuple[dict, dict]:
    """Returns (summary, {seq: hash}) for every kept record."""
    problems, hashes = [], {}
    first = last = None
    prev_hash = None
    segs = sorted(p for p in Path(folder).glob("*.jsonl") if len(p.stem) == 10)
    for seg in segs:
        for n, line in enumerate(seg.read_bytes().splitlines(), 1):
            if not line.strip():
                continue
            where = f"{seg.name}:{n}"
            try:
                rec = json.loads(line)
            except ValueError:
                problems.append({"code": "not_json", "at": where})
                prev_hash = None
                continue
            if record_hash(rec) != rec.get("hash"):
                problems.append({"code": "hash_mismatch", "at": where, "seq": rec.get("seq")})
            if first is None:
                first = rec
            elif last is not None:
                if rec.get("seq") != last.get("seq", 0) + 1:
                    problems.append({"code": "seq_gap", "at": where, "after": last.get("seq"),
                                     "got": rec.get("seq")})
                if rec.get("prev") != prev_hash:
                    problems.append({"code": "broken_link", "at": where, "seq": rec.get("seq")})
            hashes[rec.get("seq")] = rec.get("hash")
            last, prev_hash = rec, rec.get("hash")
    summary = {"records": len(hashes), "problems": problems}
    if first:
        summary["first"] = {"seq": first["seq"], "t": first["t"],
                            "starts_at_genesis": first.get("prev") == GENESIS}
        summary["last"] = {"seq": last["seq"], "t": last["t"], "head": last["hash"]}
    return summary, hashes


def check_receipts(path: Path, keys_path: Path, install_id: str | None, hashes: dict) -> dict:
    keys = {k["key_id"]: k for k in json.loads(Path(keys_path).read_text())["keys"]
            if k.get("alg") == "Ed25519"}
    out = {"receipts": 0, "good": 0, "problems": [], "latest_app_time": None}
    for n, line in enumerate(Path(path).read_text().splitlines(), 1):
        if not line.strip():
            continue
        out["receipts"] += 1
        try:
            item = json.loads(line)
            r, sig = item["receipt"], b64u(item["sig"])
        except (ValueError, KeyError, TypeError):
            out["problems"].append({"code": "receipt_unreadable", "line": n})
            continue
        k = keys.get(r.get("key_id"))
        if not k:
            out["problems"].append({"code": "unknown_key", "line": n, "key_id": r.get("key_id")})
            continue
        if not ed25519_verify(b64u(k["public_key"]), receipt_message(r), sig):
            out["problems"].append({"code": "bad_signature", "line": n, "seq": r.get("seq")})
            continue
        if install_id and r.get("install_id") != install_id:
            out["problems"].append({"code": "other_install", "line": n})
            continue
        local = hashes.get(r["seq"])
        if local is None:
            if hashes and r["seq"] < min(hashes):
                out["before_kept"] = out.get("before_kept", 0) + 1  # pruned here, kept by the witness
            else:
                out["problems"].append({"code": "seq_not_kept_locally", "line": n, "seq": r["seq"]})
                continue
        elif local != r["head"]:
            out["problems"].append({"code": "head_differs", "line": n, "seq": r["seq"]})
            continue
        out["good"] += 1
        if out["latest_app_time"] is None or r["received_at"] > out["latest_app_time"]:
            out["latest_app_time"] = r["received_at"]
    return out


def check_heads(path: Path, hashes: dict) -> dict:
    return compare_heads(json.loads(Path(path).read_text()), hashes)


def compare_heads(data: dict, hashes: dict) -> dict:
    app = {h["seq"]: h["head"] for h in data.get("heads", [])}
    kept = set(hashes)
    lo = min(kept) if kept else 0
    return {
        "app_heads": len(app),
        "differ": sorted(s for s in app if s in hashes and hashes[s] != app[s]),
        # A head the app has for a sequence the chain should still hold.
        "missing_locally": sorted(s for s in app if s not in hashes and s >= lo),
        "latest_app_seq": max(app) if app else None,
        "local_ahead_of_app": (max(kept) - max(app)) if app and kept else None,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Check a RosmarOps Witness chain.")
    ap.add_argument("chain")
    ap.add_argument("--receipts")
    ap.add_argument("--keys")
    ap.add_argument("--heads")
    ap.add_argument("--install-id")
    a = ap.parse_args(argv)
    summary, hashes = check_chain(Path(a.chain))
    result = {"chain": summary}
    ok = not summary["problems"]
    if a.receipts:
        if not a.keys:
            ap.error("--receipts needs --keys (the witness public keys)")
        result["receipts"] = check_receipts(Path(a.receipts), Path(a.keys), a.install_id, hashes)
        ok = ok and not result["receipts"]["problems"]
    if a.heads:
        result["heads"] = check_heads(Path(a.heads), hashes)
        ok = ok and not result["heads"]["differ"] and not result["heads"]["missing_locally"]
    result["ok"] = ok
    json.dump(result, sys.stdout, indent=1)
    sys.stdout.write("\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
