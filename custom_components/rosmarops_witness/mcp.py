"""What the chain keeps from an MCP message (rule 4), and nothing more.

From the request: the method, the tool, and the entity and area named in its
arguments (`name`, `area`, `floor`). The action is the tool itself
(HassTurnOn, HassLightSet...). Every other argument is dropped here, before
anything is written.

From the response: only whether it was an error (`isError` on a tool result,
or a JSON-RPC `error`), never its content.

Pure module: no Home Assistant import.
"""

from __future__ import annotations

import json

from .const import MAX_NAMED_LEN, NAMED_ARGS


def _short(v) -> str | None:
    if isinstance(v, str):
        return v[:MAX_NAMED_LEN]
    if isinstance(v, list):  # some tools accept a list of names
        return ",".join(str(x) for x in v if isinstance(x, str))[:MAX_NAMED_LEN]
    return None


def summarize_request(body: bytes) -> list[dict]:
    """One summary per JSON-RPC message in the body. Unparseable: one entry
    with method "?" so the call still leaves a trace."""
    if not body:
        return []
    try:
        msg = json.loads(body)
    except ValueError:
        return [{"method": "?"}]
    msgs = msg if isinstance(msg, list) else [msg]
    out = []
    for m in msgs:
        if not isinstance(m, dict):
            out.append({"method": "?"})
            continue
        s = {"method": str(m.get("method", "?"))[:64]}
        if "id" in m:
            s["rpc_id"] = str(m["id"])[:32]
        params = m.get("params") if isinstance(m.get("params"), dict) else {}
        if s["method"] == "tools/call":
            s["tool"] = str(params.get("name", "?"))[:64]
            args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            for k in NAMED_ARGS:
                v = _short(args.get(k))
                if v:
                    s[k] = v
        out.append(s)
    return out


def _messages_from_sse(text: str) -> list:
    msgs, data = [], []
    for line in text.splitlines() + [""]:
        if line.startswith("data:"):
            data.append(line[5:].lstrip())
        elif not line.strip() and data:
            try:
                msgs.append(json.loads("\n".join(data)))
            except ValueError:
                pass
            data = []
    return msgs


def summarize_response(content_type: str, body: bytes) -> dict:
    """{"is_error": bool, "rpc_error": code?}. Never any content."""
    msgs: list = []
    text = body.decode("utf-8", "replace") if body else ""
    if "text/event-stream" in (content_type or ""):
        msgs = _messages_from_sse(text)
    elif text:
        try:
            parsed = json.loads(text)
            msgs = parsed if isinstance(parsed, list) else [parsed]
        except ValueError:
            return {"is_error": True, "rpc_error": "unparseable"}
    res: dict = {"is_error": False}
    for m in msgs:
        if not isinstance(m, dict):
            continue
        if isinstance(m.get("error"), dict):
            res["is_error"] = True
            res["rpc_error"] = m["error"].get("code")
        r = m.get("result")
        if isinstance(r, dict) and r.get("isError") is True:
            res["is_error"] = True
    return res
