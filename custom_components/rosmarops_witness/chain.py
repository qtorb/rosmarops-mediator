"""The local chain: an append-only record of every MCP message, hash-linked.

Pure module (no Home Assistant import), so it is tested on its own and the
standalone `verify` reads the same format.

Format: one JSON object per line, in one file per UTC day
(`chain/YYYY-MM-DD.jsonl`). Each record carries `seq`, `prev` (the hash of the
record before it, 64 zeros for the first one ever) and `hash`, the SHA-256 of
the canonical JSON of the record without `hash`. Canonical JSON: keys sorted,
no spaces, UTF-8.

Pruning removes whole day files older than the retention. The first record
left then has a `prev` that no file holds; `verify` reports that as the start
of what is kept, and the witness heads prove the part before it existed.

Fail closed (rule 8): `append` writes, flushes and fsyncs before it returns. If
any of that fails it raises, and the caller must not forward the message.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
from pathlib import Path

GENESIS = "0" * 64


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def record_hash(rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k != "hash"}
    return hashlib.sha256(canonical(body)).hexdigest()


def _day(ts_ms: int) -> str:
    return _dt.datetime.fromtimestamp(ts_ms / 1000, _dt.timezone.utc).strftime("%Y-%m-%d")


class ChainError(Exception):
    """The chain could not be written. The message must not be forwarded."""


class Chain:
    def __init__(self, directory: Path):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.seq, self.head, self.kind = 0, GENESIS, None
        last = self._last_record()
        if last is not None:
            if record_hash(last) != last.get("hash"):
                raise ChainError("last record does not match its hash")
            self.seq, self.head, self.kind = last["seq"], last["hash"], last["kind"]

    def segments(self) -> list[Path]:
        return sorted(p for p in self.dir.glob("*.jsonl") if len(p.stem) == 10)

    def _last_record(self):
        for seg in reversed(self.segments()):
            lines = [l for l in seg.read_bytes().splitlines() if l.strip()]
            if lines:
                try:
                    return json.loads(lines[-1])
                except ValueError as err:
                    # A torn last line (power cut mid-write) is not repaired
                    # silently: the person sees it in verify.
                    raise ChainError(f"last line of {seg.name} is not JSON") from err
        return None

    def append(self, kind: str, ts_ms: int, **fields) -> dict:
        rec = {"seq": self.seq + 1, "t": ts_ms, "kind": kind, "prev": self.head, **fields}
        rec["hash"] = record_hash(rec)
        line = canonical(rec) + b"\n"
        path = self.dir / f"{_day(ts_ms)}.jsonl"
        try:
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                if os.write(fd, line) != len(line):
                    raise OSError("short write")
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as err:
            raise ChainError(f"cannot write the chain: {err}") from err
        self.seq, self.head, self.kind = rec["seq"], rec["hash"], kind
        return rec

    def prune(self, today_ms: int, days: int) -> list[str]:
        """Remove day files older than `days`. Never removes the current file."""
        cutoff = _dt.datetime.fromtimestamp(today_ms / 1000, _dt.timezone.utc).date() - _dt.timedelta(days=days)
        removed = []
        segs = self.segments()
        for seg in segs[:-1]:
            if _dt.date.fromisoformat(seg.stem) < cutoff:
                seg.unlink()
                removed.append(seg.name)
        return removed

    def delete_all(self) -> None:
        for seg in self.segments():
            seg.unlink()
        self.seq, self.head, self.kind = 0, GENESIS, None
