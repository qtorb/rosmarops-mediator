import base64
import hashlib
import json
from pathlib import Path

KEYS = Path(__file__).parent.parent / "custom_components" / "rosmarops_witness" / "witness_keys.json"


def test_shipped_keys_are_well_formed():
    keys = json.loads(KEYS.read_text())["keys"]
    assert keys, "the witness is on, so at least one key must ship"
    for k in keys:
        raw = base64.urlsafe_b64decode(k["public_key"] + "=" * (-len(k["public_key"]) % 4))
        assert k["alg"] == "Ed25519" and len(raw) == 32
        assert k["key_id"] == hashlib.sha256(raw).hexdigest()[:16]
