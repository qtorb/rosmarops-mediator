"""The witness sender: witness.v1 to app.rosmarops.com (rule 6).

What leaves this box, and nothing more: the installation id, the sequence
number, the chain head, the kind (start, seal or mcp) and the mediator's time,
signed with this installation's own key. Every 10 seconds the latest record is
sent, changed or not (a beat), and at once on start and seal. The receipt the
app signs is kept next to the chain.

Only to https://app.rosmarops.com, with standard TLS verification, no
redirects, a 10 s timeout and a 16 KB answer at most. The host is fixed here,
not configurable.

The witness never stops the mediator: if it cannot be reached, calls go on and
the next beat tries again. What fails closed is the local chain (rule 8).

Contract: qtorb/rosmarops-vigil docs/research/2026-12-14-cto-88-testigo-witness-v1.md.
The message bytes are those of contract/witness-v1-vectors.json.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import verify

APP = "https://app.rosmarops.com"
HEADS = "/api/v1/witness/heads"
LIST = "/api/v1/witness/heads/list"
DELETE = "/api/v1/witness/delete"
TIMEOUT_SECONDS = 10
MAX_ANSWER = 16_384
BEAT_SECONDS = 10
KEEP_BEAT_RECEIPT_EVERY_MS = 3_600_000  # one beat receipt per hour; all receipts of new records

KINDS = ("start", "seal")  # anything else is "mcp" for the witness


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def message(kind: str, *fields) -> bytes:
    return (f"rosmarops-witness-v1/{kind}\n" + "\n".join(str(f) for f in fields)).encode()


def witness_kind(chain_kind: str | None) -> str:
    return chain_kind if chain_kind in KINDS else "mcp"


class InstallKey:
    """This installation's Ed25519 key. The private half never leaves the box."""

    def __init__(self, raw_b64u: str | None = None):
        self._k = (Ed25519PrivateKey.from_private_bytes(verify.b64u(raw_b64u)) if raw_b64u
                   else Ed25519PrivateKey.generate())

    def private_b64u(self) -> str:
        from cryptography.hazmat.primitives import serialization as s
        return b64u(self._k.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption()))

    def public_b64u(self) -> str:
        return b64u(self._k.public_key().public_bytes_raw())

    def sign(self, data: bytes) -> str:
        return b64u(self._k.sign(data))


def head_request(key: InstallKey, install_id: str, seq: int, head: str, kind: str, t_ms: int,
                 first: bool) -> dict:
    body = {"v": 1, "install_id": install_id, "seq": seq, "head": head, "kind": kind,
            "mediator_time": t_ms, "sig": key.sign(message("head", install_id, seq, head, kind, t_ms))}
    if first:
        body["install_key"] = key.public_b64u()
    return body


def list_request(key: InstallKey, install_id: str, since_seq: int, now_ms: int) -> dict:
    return {"install_id": install_id, "since_seq": since_seq, "now": now_ms,
            "sig": key.sign(message("list", install_id, since_seq, now_ms))}


def delete_request(key: InstallKey, install_id: str, now_ms: int) -> dict:
    return {"install_id": install_id, "now": now_ms, "sig": key.sign(message("delete", install_id, now_ms))}


def load_keys(path: Path) -> dict:
    """The witness public keys shipped with the integration (also published on
    rosmarops.com). Unknown key ids are kept but flagged by verify."""
    try:
        data = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return {}
    return {k["key_id"]: verify.b64u(k["public_key"]) for k in data.get("keys", []) if k.get("alg") == "Ed25519"}


def check_receipt(answer: dict, sent: dict, keys: dict) -> str | None:
    """None if the receipt is for what was sent and signed by a known key,
    otherwise a problem code."""
    try:
        r, sig = answer["receipt"], verify.b64u(answer["sig"])
    except (KeyError, TypeError, ValueError):
        return "receipt_unreadable"
    for k in ("install_id", "seq", "head", "kind", "mediator_time"):
        if r.get(k) != sent[k]:
            return "receipt_other_content"
    pub = keys.get(r.get("key_id"))
    if pub is None:
        return "unknown_key"
    if not verify.ed25519_verify(pub, verify.receipt_message(r), sig):
        return "bad_signature"
    return None


class ReceiptLog:
    """receipts.jsonl next to the chain: every receipt for a new record, and
    one beat receipt per hour (the app keeps only the last beat)."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.last_seq_kept = -1
        self.last_beat_kept_ms = 0
        if self.path.exists():
            for line in self.path.read_text().splitlines()[-1:]:
                try:
                    self.last_seq_kept = json.loads(line)["receipt"]["seq"]
                except (ValueError, KeyError):
                    pass

    def keep(self, answer: dict) -> bool:
        r = answer["receipt"]
        if r["seq"] == self.last_seq_kept and r["received_at"] - self.last_beat_kept_ms < KEEP_BEAT_RECEIPT_EVERY_MS:
            return False
        line = json.dumps({"receipt": r, "sig": answer["sig"]}, sort_keys=True, separators=(",", ":")) + "\n"
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, line.encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        self.last_beat_kept_ms = r["received_at"]
        self.last_seq_kept = r["seq"]
        return True
