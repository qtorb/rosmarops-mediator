import base64
import json

import pytest

from rosmarops_witness import verify
from rosmarops_witness.chain import Chain

crypto = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def test_pure_ed25519_agrees_with_cryptography():
    k = crypto.Ed25519PrivateKey.generate()
    pub = k.public_key().public_bytes_raw()
    for msg in (b"", b"abc", bytes(range(200))):
        sig = k.sign(msg)
        assert verify.ed25519_verify(pub, msg, sig)
        assert not verify.ed25519_verify(pub, msg + b"x", sig)
        bad = bytearray(sig)
        bad[5] ^= 1
        assert not verify.ed25519_verify(pub, msg, bytes(bad))


def test_rfc8032_test_vector_1():
    pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert verify.ed25519_verify(pub, b"", sig)


def test_receipts_against_chain(tmp_path):
    k = crypto.Ed25519PrivateKey.generate()
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps({"keys": [{"key_id": "k1", "alg": "Ed25519",
                                          "public_key": b64u(k.public_key().public_bytes_raw())}]}))
    chain_dir = tmp_path / "chain"
    c = Chain(chain_dir)
    recs = [c.append("mcp", 1_765_700_000_000 + i) for i in range(3)]
    _, hashes = verify.check_chain(chain_dir)

    def receipt(seq, head, kind="mcp", key_id="k1"):
        r = {"v": 1, "install_id": "i" * 32, "seq": seq, "head": head, "kind": kind,
             "mediator_time": 1, "received_at": 2 + seq, "key_id": key_id}
        return {"receipt": r, "sig": b64u(k.sign(verify.receipt_message(r)))}

    lines = [receipt(1, recs[0]["hash"]), receipt(3, recs[2]["hash"]),
             receipt(2, "f" * 64), {**receipt(2, recs[1]["hash"]), "sig": b64u(b"\0" * 64)}]
    rp = tmp_path / "receipts.jsonl"
    rp.write_text("".join(json.dumps(x) + "\n" for x in lines))
    out = verify.check_receipts(rp, keys, "i" * 32, hashes)
    assert out["good"] == 2 and out["latest_app_time"] == 5
    assert sorted(p["code"] for p in out["problems"]) == ["bad_signature", "head_differs"]


def test_cli_exit_codes(tmp_path, capsys):
    c = Chain(tmp_path)
    c.append("start", 1_765_700_000_000)
    assert verify.main([str(tmp_path)]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_contract_vectors_verify():
    from pathlib import Path
    v = json.loads((Path(__file__).parent.parent / "contract" / "witness-v1-vectors.json").read_text())
    r = v["receipt_response"]
    assert verify.receipt_message(r["receipt"]).hex() == v["receipt_message_hex"]
    assert verify.ed25519_verify(verify.b64u(v["witness_public_key"]), verify.receipt_message(r["receipt"]),
                                 verify.b64u(r["sig"]))
