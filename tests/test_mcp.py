import json

from rosmarops_witness.mcp import summarize_request, summarize_response


def test_only_named_entity_and_area_are_kept():
    body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {
        "name": "HassTurnOn", "arguments": {"name": "Kitchen light", "area": "Kitchen",
                                             "brightness": 80, "secret_note": "SECRET-XYZ"}}}).encode()
    s = summarize_request(body)
    assert s == [{"method": "tools/call", "rpc_id": "7", "tool": "HassTurnOn",
                  "name": "Kitchen light", "area": "Kitchen"}]
    assert "SECRET" not in json.dumps(s)


def test_batches_and_garbage():
    assert summarize_request(b"not json") == [{"method": "?"}]
    assert [m["method"] for m in summarize_request(b'[{"method":"initialize","id":1},{"method":"notifications/initialized"}]')] == [
        "initialize", "notifications/initialized"]
    assert summarize_request(b"") == []


def test_response_error_flags_without_content():
    ok = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "SECRET"}]}})
    assert summarize_response("application/json", ok.encode()) == {"is_error": False}
    err = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"isError": True, "content": []}})
    assert summarize_response("application/json", err.encode())["is_error"]
    rpc = 'event: message\ndata: {"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"SECRET"}}\n\n'
    r = summarize_response("text/event-stream", rpc.encode())
    assert r == {"is_error": True, "rpc_error": -32602}
