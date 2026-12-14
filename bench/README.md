# Bench

End-to-end checks run in the CTO-87 bench: a test Home Assistant 2026.12.2 with demo devices, in containers, with no real accounts and no internet. See qtorb/rosmarops-vigil `docs/research/cto-87/` for the bench itself.

- `e2e.py` (from the bench laptop): set-up, agent key, MCP through the mediator, isolation from the rest of Home Assistant, attempt limit, OAuth sign-in approved in Repairs, verify.
- `failclosed_latency.py` (from the bench laptop): latency against the direct route, and a call while the chain cannot be written.
- `witness_e2e.py` (from the bench host): the witness sender against `app_stub.py`.
- `live_check.py` (anywhere with internet): `witness.v1` against the real app.rosmarops.com, with a throwaway test installation deleted at the end.
- `app_stub.py`: a stand-in for app.rosmarops.com's `witness.v1`, signing with the TEST key of `contract/witness-v1-vectors.json`.

For the witness checks, and only in the bench:
- `app.rosmarops.com` resolves to the stub's container;
- the stub's certificate is signed by a bench CA added to the test Home Assistant's trust store;
- the bench copy of the integration has `WITNESS_ENABLED = True` and the test witness key in `witness_keys.json`.

The product code is the same: the host is fixed and TLS is verified as usual.

Evidence: `evidence-2026-12-14.txt` (mediator) and `evidence-2026-12-14-witness.txt` (witness sender).
