import json
import os

import pytest

from rosmarops_witness import verify
from rosmarops_witness.chain import GENESIS, Chain, ChainError, canonical, record_hash

DAY = 86_400_000
T0 = 1_765_700_000_000  # 2025-12-14, any fixed instant


def test_append_links_and_survives_reopen(tmp_path):
    c = Chain(tmp_path)
    a = c.append("start", T0)
    b = c.append("mcp", T0 + 1, method="tools/call", tool="HassTurnOn", name="Kitchen")
    assert a["prev"] == GENESIS and b["prev"] == a["hash"] and b["seq"] == 2
    again = Chain(tmp_path)
    assert (again.seq, again.head) == (2, b["hash"])
    assert again.append("seal", T0 + 2)["prev"] == b["hash"]


def test_canonical_matches_verify(tmp_path):
    rec = {"b": "é/x", "a": 1, "hash": "z"}
    assert canonical(rec) == verify.canonical(rec)
    assert record_hash(rec) == verify.record_hash(rec)


def test_file_per_day_and_permissions(tmp_path):
    c = Chain(tmp_path)
    c.append("start", T0)
    c.append("mcp", T0 + DAY)
    segs = c.segments()
    assert len(segs) == 2
    assert oct(os.stat(segs[0]).st_mode & 0o777) == "0o600"


def test_verify_clean_and_tampered(tmp_path):
    c = Chain(tmp_path)
    for i in range(5):
        c.append("mcp", T0 + i, tool=f"t{i}")
    s, hashes = verify.check_chain(tmp_path)
    assert s["problems"] == [] and s["records"] == 5 and s["first"]["starts_at_genesis"]
    seg = c.segments()[0]
    lines = seg.read_text().splitlines()
    rec = json.loads(lines[2])
    rec["tool"] = "HassUnlock"  # change history without fixing the hash
    lines[2] = json.dumps(rec)
    seg.write_text("\n".join(lines) + "\n")
    codes = {p["code"] for p in verify.check_chain(tmp_path)[0]["problems"]}
    assert "hash_mismatch" in codes


def test_verify_sees_a_rewritten_tail(tmp_path):
    # Recomputing hashes after an edit keeps the chain internally valid:
    # only the witness can show it. The local check must still pass, and the
    # heads check must flag the difference.
    c = Chain(tmp_path)
    for i in range(3):
        c.append("mcp", T0 + i, tool=f"t{i}")
    _, before = verify.check_chain(tmp_path)
    seg = c.segments()[0]
    recs = [json.loads(l) for l in seg.read_text().splitlines()]
    recs[1]["tool"] = "other"
    prev = recs[0]["hash"]
    for r in recs[1:]:
        r["prev"] = prev
        r["hash"] = record_hash(r)
        prev = r["hash"]
    seg.write_text("".join(json.dumps(r) + "\n" for r in recs))
    s, after = verify.check_chain(tmp_path)
    assert s["problems"] == []
    heads = tmp_path / "heads.json"
    heads.write_text(json.dumps({"heads": [{"seq": k, "head": v} for k, v in before.items()]}))
    out = verify.check_heads(heads, after)
    assert out["differ"] == [2, 3]


def test_prune_keeps_current_and_verify_reports_start(tmp_path):
    c = Chain(tmp_path)
    for d in range(5):
        c.append("mcp", T0 + d * DAY)
    removed = c.prune(T0 + 4 * DAY, days=2)
    assert len(removed) == 2
    s, _ = verify.check_chain(tmp_path)
    assert s["problems"] == [] and s["first"]["seq"] == 3 and not s["first"]["starts_at_genesis"]


def test_torn_last_line_is_not_repaired_silently(tmp_path):
    c = Chain(tmp_path)
    c.append("mcp", T0)
    with open(c.segments()[0], "a") as f:
        f.write('{"seq": 2, "t"')
    with pytest.raises(ChainError):
        Chain(tmp_path)


def test_write_failure_raises(tmp_path):
    c = Chain(tmp_path)
    c.append("start", T0)
    # Tomorrow's file cannot be opened for writing: the append must fail
    # loudly and leave the chain where it was.
    (tmp_path / "2025-12-15.jsonl").mkdir()
    with pytest.raises(ChainError):
        c.append("mcp", T0 + DAY)
    assert c.seq == 1
