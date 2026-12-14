# RosmarOps Witness

An MCP mediator for Home Assistant that keeps a tamper-evident record of what AI agents do.

Status: first build, for the private beta. Not released.

## What it is

RosmarOps Witness is a Home Assistant integration. It runs inside Home Assistant, with all of Home Assistant's permissions, and its code is open: you can read everything it does in this folder.

It gives AI agents (Claude, ChatGPT, Claude Code and other MCP clients) a door into Home Assistant's MCP server that:

- **needs its own credential.** An agent never gets a Home Assistant token. A key or sign-in that works here works nowhere else in Home Assistant.
- **writes every message down first.** Each MCP message goes into a local, hash-linked chain before it reaches Home Assistant. If the chain cannot be written, the call is refused.
- **keeps only what identifies the action.** The record holds the time, the method, the tool, the entity and area named, the result (status and error flag), the agent, salted hashes of the credential and session, and the source address. It never keeps other arguments, responses or tokens.
- **limits guessing.** Ten failed credentials from one address in ten minutes block further failed attempts from that address until the ten minutes end. A valid credential always passes.

## How it works

```
agent ──(its own key or token)──> /api/rosmarops_witness/mcp
                                   │ 1. check the credential (and the attempt limit)
                                   │ 2. write the call to the chain (fsync), or refuse
                                   │ 3. forward to /api/mcp/assist on 127.0.0.1
                                   │    as the mediator's own Home Assistant user
                                   │ 4. write the result to the chain
                                   ▼
                              Home Assistant MCP server
```

The mediator's own Home Assistant user is called "AI agent (via RosmarOps)", so Home Assistant's activity log shows that an agent acted. It is a non-admin, local-only system user: nobody can sign in with it, and its token lives only in memory. Deleting the integration deletes this user.

## Install (beta)

1. Set up Home Assistant's **Model Context Protocol Server** integration.
2. In HACS, add `https://github.com/qtorb/rosmarops-mediator` as a custom repository (type: Integration), install **RosmarOps Witness** and restart Home Assistant. Without HACS: copy `custom_components/rosmarops_witness` into your `config/custom_components/` folder and restart.
3. Settings › Devices & services › Add integration › **RosmarOps Witness**.

## Connect an agent

**With a key (local clients).** Settings › Devices & services › RosmarOps Witness › Configure › *Add an agent with a key*. The key is shown once; only its hash is kept. Give the agent:

- address: `http://<your Home Assistant>:8123/api/rosmarops_witness/mcp`
- header: `Authorization: Bearer <key>`

**With sign-in (clients that support MCP OAuth).** Give the agent the same address and nothing else. It will open a page that shows a code. In Home Assistant, Settings › Repairs shows "*agent* asks to use the mediator" with a code: approve only if both codes match.

To remove agents: Configure › *Revoke agents*.

## Check the record

- In Home Assistant: Developer tools › Actions › `rosmarops_witness.verify`.
- Anywhere, with Python 3 and nothing else, on a copy of the chain:

```
python3 custom_components/rosmarops_witness/verify.py <config>/rosmarops_witness/chain
```

It reports whether every record matches its hash and links to the one before, and where the kept part starts. Exit code 0 means nothing is wrong.

With the witness on, add the receipts, the witness public keys (published at `https://rosmarops.com/.well-known/rosmarops-witness-keys.json`) and, if you downloaded them, the heads the app holds:

```
python3 verify.py <chain> --receipts receipts.jsonl --keys rosmarops-witness-keys.json --heads heads.json
```

It then also says which receipts check out, which heads differ from the local record, and the latest time the app gives. The `rosmarops_witness.verify` action does the same inside Home Assistant, asking the app for its heads.

## What it does not record

The mediator forwards one route only, Home Assistant's `/api/mcp/assist`. If an agent asks Home Assistant for anything else, Home Assistant itself refuses it, and the refusal is in Home Assistant's log, not in the mediator's record.

If the outside witness is not running, the record proves the order of what happened, not that nobody rewrote it.

## Where things are kept

- The chain: `<config>/rosmarops_witness/chain/YYYY-MM-DD.jsonl`, one file per UTC day, for 180 days.
- Agent keys and tokens, as hashes only, and the installation id: Home Assistant's `.storage/rosmarops_witness.state`.

## Turning it off

- **Delete the integration:** removes its Home Assistant user, and with it its token, and all agent keys and tokens. The chain stays on disk: it is your evidence.
- **Delete the record:** Configure › *Delete the local record*. Cannot be undone.

## The outside witness

A chain on its own proves order. Someone with access to Home Assistant's disk could rewrite it consistently, so it would still check out. The outside witness makes that visible.

Every 10 seconds, and at once when the mediator starts or stops, it sends to `https://app.rosmarops.com` (format `witness.v1`):
- a random installation id;
- the latest sequence number;
- the chain head (a 64-character hash);
- the kind (`start`, `seal` or `mcp`);
- the mediator's time.

Nothing else: no tools, entities, agents or addresses. Each send is signed with a key this installation generates and never sends; the app keeps only its public half, so nobody else can write or delete heads for this installation.

The app answers with a receipt signed with the RosmarOps witness key, with the time it received the head. Receipts are kept in `<config>/rosmarops_witness/receipts.jsonl`: every one for a new record, and one per hour while nothing changes.

- If the witness cannot be reached, the mediator keeps working; after 30 minutes Home Assistant shows a repair.
- If the witness holds a different head for the same record, Home Assistant shows an error repair: the local record was changed after the witness saw it.
- *Delete the local record* also asks the app to delete this installation's heads.

**Status:** on. The witness key is `93437f89897da9b9` (Ed25519), shipped in `witness_keys.json` and served by the app at `https://app.rosmarops.com/api/v1/witness/keys`. `bench/live_check.py` checks the contract against the real app with a throwaway installation that it deletes at the end.

## Not yet in this build

- Home Assistant remote access (Home Assistant Cloud) has not been measured yet.
- Read-only access: Home Assistant's `/api/mcp/assist` ignores the MCP Server integration's read-only option, so agents through the mediator can act, not only read.
- Home Assistant served over HTTPS directly (without a proxy) is not tested.

## Development

```
python3 -m pytest tests            # pure modules, no Home Assistant needed
```

`bench/` holds the end-to-end checks used in the test bench (a test Home Assistant with demo devices).

## License

AGPL-3.0, like the RosmarOps program. See `LICENSE`.
