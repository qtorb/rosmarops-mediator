import base64
import hashlib

from rosmarops_witness.auth import Auth, pkce_s256, redirect_ok, sha

NOW = 1_000_000.0
VER = "v" * 50
CHAL = base64.urlsafe_b64encode(hashlib.sha256(VER.encode()).digest()).rstrip(b"=").decode()


def _signed_in(a: Auth):
    c = a.register({"client_name": "Claude", "redirect_uris": ["http://localhost:3334/cb"]})
    q = {"client_id": c["client_id"], "redirect_uri": "http://localhost:3334/cb", "response_type": "code",
         "code_challenge": CHAL, "code_challenge_method": "S256", "state": "s"}
    p = a.start(q, NOW)
    return c, p


def test_keys_store_only_hashes_and_identify_the_agent():
    a = Auth()
    aid, key = a.add_key_agent("claude-code")
    assert key not in str(a.dump()) and a.agents[aid]["key_hash"] == sha(key)
    assert a.agent_for(key, NOW) == aid
    assert a.agent_for(key + "x", NOW) is None and a.agent_for("", NOW) is None
    a.revoke(aid)
    assert a.agent_for(key, NOW) is None


def test_redirects():
    assert redirect_ok("https://claude.ai/api/mcp/auth_callback")
    assert redirect_ok("http://127.0.0.1:8000/cb")
    assert not redirect_ok("http://evil.example/cb")
    assert not redirect_ok("javascript:alert(1)")
    assert not redirect_ok("https://x.example/cb#frag")


def test_full_sign_in_needs_the_person():
    a = Auth()
    c, p = _signed_in(a)
    assert p and len(p["code"]) == 9
    assert a.issue_code(p["request"], NOW) is None  # nobody approved yet
    aid = a.decide(p["request"], True)
    target, code = a.issue_code(p["request"], NOW)
    assert target["state"] == "s" and code
    form = {"grant_type": "authorization_code", "code": code, "client_id": c["client_id"],
            "redirect_uri": "http://localhost:3334/cb", "code_verifier": VER}
    t = a.exchange(form, NOW)
    assert t and a.agent_for(t["access_token"], NOW) == aid
    assert a.exchange(form, NOW) is None  # a code works once
    assert t["access_token"] not in str(a.dump()) and t["refresh_token"] not in str(a.dump())


def test_wrong_verifier_burns_the_code():
    a = Auth()
    c, p = _signed_in(a)
    a.decide(p["request"], True)
    _, code = a.issue_code(p["request"], NOW)
    form = {"grant_type": "authorization_code", "code": code, "client_id": c["client_id"],
            "redirect_uri": "http://localhost:3334/cb", "code_verifier": "wrong"}
    assert a.exchange(form, NOW) is None
    form["code_verifier"] = VER
    assert a.exchange(form, NOW) is None


def test_denied_gives_no_code_and_no_agent():
    a = Auth()
    _, p = _signed_in(a)
    assert a.decide(p["request"], False) is None
    target, code = a.issue_code(p["request"], NOW)
    assert code is None and a.agents == {}


def test_refresh_rotates_and_expiry_and_revocation():
    a = Auth()
    c, p = _signed_in(a)
    aid = a.decide(p["request"], True)
    _, code = a.issue_code(p["request"], NOW)
    t = a.exchange({"grant_type": "authorization_code", "code": code, "client_id": c["client_id"],
                    "redirect_uri": "http://localhost:3334/cb", "code_verifier": VER}, NOW)
    assert a.agent_for(t["access_token"], NOW + 3601) is None
    r = {"grant_type": "refresh_token", "refresh_token": t["refresh_token"], "client_id": c["client_id"]}
    t2 = a.exchange(r, NOW + 3601)
    assert t2 and a.agent_for(t2["access_token"], NOW + 3602) == aid
    assert a.exchange(r, NOW + 3602) is None  # the old refresh token is spent
    a.revoke(aid)
    assert a.agent_for(t2["access_token"], NOW + 3603) is None
    assert a.exchange({**r, "refresh_token": t2["refresh_token"]}, NOW + 3603) is None


def test_bad_authorization_requests():
    a = Auth()
    c = a.register({"redirect_uris": ["http://localhost/cb"]})
    base = {"client_id": c["client_id"], "redirect_uri": "http://localhost/cb", "response_type": "code",
            "code_challenge": CHAL, "code_challenge_method": "S256"}
    assert a.start(base, NOW)
    assert a.start({**base, "redirect_uri": "http://localhost/other"}, NOW) is None
    assert a.start({**base, "code_challenge_method": "plain"}, NOW) is None
    assert a.start({**base, "client_id": "nope"}, NOW) is None
    assert a.register({"redirect_uris": ["http://evil.example/cb"]}) is None


def test_pkce_rfc7636_vector():
    assert pkce_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
