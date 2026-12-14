"""Test vectors for witness.v1 (deterministic keys from fixed seeds: test only).

    python3 make_vectors.py > witness-v1-vectors.json
The app's tests must produce and accept exactly these bytes and signatures.
"""
import base64, hashlib, json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
install = Ed25519PrivateKey.from_private_bytes(bytes([1]) * 32)   # TEST ONLY
witness = Ed25519PrivateKey.from_private_bytes(bytes([2]) * 32)   # TEST ONLY
ipub = install.public_key().public_bytes_raw()
wpub = witness.public_key().public_bytes_raw()
key_id = hashlib.sha256(wpub).hexdigest()[:16]
iid = "00112233445566778899aabbccddeeff"
head = hashlib.sha256(b"example").hexdigest()

def msg(domain, *fields):
    return (f"rosmarops-witness-v1/{domain}\n" + "\n".join(str(f) for f in fields)).encode()

h_msg = msg("head", iid, 42, head, "mcp", 1797242583376)
receipt = {"v": 1, "install_id": iid, "seq": 42, "head": head, "kind": "mcp",
           "mediator_time": 1797242583376, "received_at": 1797242583512, "key_id": key_id}
r_msg = msg("receipt", iid, 42, head, "mcp", 1797242583376, 1797242583512, key_id)
l_msg = msg("list", iid, 0, 1797242590000)
d_msg = msg("delete", iid, 1797242590000)
out = {
  "note": "TEST KEYS ONLY. Seeds are 32 bytes of 0x01 (install) and 0x02 (witness).",
  "install_seed_hex": "01" * 32, "witness_seed_hex": "02" * 32,
  "install_key": b64u(ipub), "witness_public_key": b64u(wpub), "witness_key_id": key_id,
  "head_request": {"v": 1, "install_id": iid, "install_key": b64u(ipub), "seq": 42, "head": head, "kind": "mcp",
                   "mediator_time": 1797242583376, "sig": b64u(install.sign(h_msg))},
  "head_message_hex": h_msg.hex(),
  "receipt_response": {"receipt": receipt, "sig": b64u(witness.sign(r_msg))},
  "receipt_message_hex": r_msg.hex(),
  "list_request": {"install_id": iid, "since_seq": 0, "now": 1797242590000, "sig": b64u(install.sign(l_msg))},
  "list_message_hex": l_msg.hex(),
  "delete_request": {"install_id": iid, "now": 1797242590000, "sig": b64u(install.sign(d_msg))},
  "delete_message_hex": d_msg.hex(),
}
print(json.dumps(out, indent=1))
