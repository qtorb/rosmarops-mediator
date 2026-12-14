import json
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from rosmarops_witness import verify, witness as w  # noqa: E402

V = json.loads((Path(__file__).parent.parent / "contract" / "witness-v1-vectors.json").read_text())
INSTALL = w.InstallKey(w.b64u(bytes([1]) * 32))  # test seed from the vectors


def test_requests_match_the_contract_vectors():
    h = V["head_request"]
    assert w.head_request(INSTALL, h["install_id"], h["seq"], h["head"], h["kind"], h["mediator_time"],
                          first=True) == h
    l = V["list_request"]
    assert w.list_request(INSTALL, l["install_id"], l["since_seq"], l["now"]) == l
    d = V["delete_request"]
    assert w.delete_request(INSTALL, d["install_id"], d["now"]) == d
    assert "install_key" not in w.head_request(INSTALL, h["install_id"], 1, h["head"], "mcp", 1, first=False)


def test_only_the_rule_6_fields_leave():
    body = w.head_request(INSTALL, "0" * 32, 7, "a" * 64, w.witness_kind("refused"), 123, first=False)
    assert set(body) == {"v", "install_id", "seq", "head", "kind", "mediator_time", "sig"}
    assert body["kind"] == "mcp" and w.witness_kind("start") == "start" and w.witness_kind("seal") == "seal"


def test_key_survives_a_round_trip():
    k = w.InstallKey()
    again = w.InstallKey(k.private_b64u())
    assert again.public_b64u() == k.public_b64u()


def _keys():
    r = V["receipt_response"]["receipt"]
    return {r["key_id"]: verify.b64u(V["witness_public_key"])}


def test_check_receipt():
    sent = V["head_request"]
    ans = V["receipt_response"]
    assert w.check_receipt(ans, sent, _keys()) is None
    assert w.check_receipt(ans, {**sent, "seq": 43}, _keys()) == "receipt_other_content"
    assert w.check_receipt(ans, sent, {}) == "unknown_key"
    forged = {"receipt": ans["receipt"], "sig": w.b64u(Ed25519PrivateKey.generate().sign(b"x"))}
    assert w.check_receipt(forged, sent, _keys()) == "bad_signature"
    assert w.check_receipt({"nope": 1}, sent, _keys()) == "receipt_unreadable"


def test_receipt_log_keeps_new_records_and_one_beat_an_hour(tmp_path):
    log = w.ReceiptLog(tmp_path / "receipts.jsonl")
    base = V["receipt_response"]

    def ans(seq, at):
        return {"receipt": {**base["receipt"], "seq": seq, "received_at": at}, "sig": base["sig"]}

    assert log.keep(ans(1, 1_000))
    assert not log.keep(ans(1, 11_000))        # a beat 10 s later
    assert log.keep(ans(1, 1_000 + 3_600_000))  # an hour later
    assert log.keep(ans(2, 1_000 + 3_610_000))  # a new record, always
    assert len((tmp_path / "receipts.jsonl").read_text().splitlines()) == 3
    assert w.ReceiptLog(tmp_path / "receipts.jsonl").last_seq_kept == 2


def test_app_host_is_fixed():
    assert w.APP == "https://app.rosmarops.com"
