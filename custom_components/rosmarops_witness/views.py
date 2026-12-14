"""The mediator's routes inside Home Assistant's web server.

Every route has `requires_auth = False`: Home Assistant does not authenticate
them, the mediator does, with its own credential (§4). A credential that works
here works nowhere else in Home Assistant, and no Home Assistant token ever
reaches an agent (CTO-87 H7).

Views are registered once per Home Assistant start (Home Assistant cannot
unregister a view). When the integration is unloaded they answer 503.
"""

from __future__ import annotations

import html
import json
import time
from pathlib import Path
from urllib.parse import urlencode

from aiohttp import ClientError, ClientTimeout, web
from homeassistant.components.http import HomeAssistantView
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .chain import ChainError
from .const import BASE, DOMAIN, UPSTREAM_PATH
from .mcp import summarize_request, summarize_response

MAX_REQUEST = 1 << 20     # 1 MB from the agent
MAX_RESPONSE = 8 << 20    # 8 MB from Home Assistant
FORWARD_IN = ("content-type", "accept", "mcp-session-id", "mcp-protocol-version", "last-event-id")
FORWARD_OUT = ("content-type", "mcp-session-id")
PAGE_HEADERS = {"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                "Cache-Control": "no-store"}

_MESSAGES = json.loads((Path(__file__).parent / "messages" / "en.json").read_text())


def msg(key: str, **kw) -> str:
    return html.escape(_MESSAGES[key]).format(**{k: html.escape(str(v)) for k, v in kw.items()})


def _rt(hass):
    return hass.data.get(DOMAIN)


def _bearer(request) -> str:
    kind, _, value = request.headers.get("Authorization", "").partition(" ")
    return value.strip() if kind.lower() == "bearer" else ""


def _base(request) -> str:
    # Built from the request, so it is the address the client used (local or
    # remote). Behind a proxy it relies on Home Assistant's forwarded headers.
    return f"{request.scheme}://{request.host}{BASE}"


def _page(title_key: str, body: str, status: int = 200, refresh: str | None = None) -> web.Response:
    head = f'<meta http-equiv="refresh" content="3;url={html.escape(refresh)}">' if refresh else ""
    doc = (f'<!doctype html><html lang="en"><head><meta charset="utf-8">{head}'
           f"<title>{msg(title_key)}</title></head><body>{body}</body></html>")
    return web.Response(status=status, text=doc, content_type="text/html", headers=PAGE_HEADERS)


class McpView(HomeAssistantView):
    url = f"{BASE}/mcp"
    name = "api:rosmarops_witness:mcp"
    requires_auth = False

    async def post(self, request):
        return await self._handle(request)

    async def get(self, request):
        return await self._handle(request)

    async def delete(self, request):
        return await self._handle(request)

    async def _handle(self, request: web.Request) -> web.Response:
        hass = request.app["hass"]
        rt = _rt(hass)
        if rt is None:
            return web.Response(status=503)
        t0 = time.perf_counter()
        src = request.remote or "?"
        bearer = _bearer(request)
        agent = rt.auth.agent_for(bearer, time.time())
        # A valid credential always passes; the limit only stops an address
        # that keeps failing.
        if agent is None:
            # No credential at all is the first step of discovery, not an
            # attempt: it gets the 401 that points to the sign-in.
            if bearer and rt.limiter.blocked(src):
                await rt.refused("rate_limited", src)
                return web.Response(status=429, headers={"Retry-After": str(rt.limiter.retry_after(src))})
            if bearer:
                count, blocked = rt.limiter.fail(src)
                await rt.refused("bad_credential", src, count=count, blocked=blocked)
            return web.Response(status=401, headers={
                "WWW-Authenticate": f'Bearer resource_metadata="{_base(request)}/oauth-protected-resource"'})

        body = await request.content.read(MAX_REQUEST + 1)
        if len(body) > MAX_REQUEST:
            return web.Response(status=413)
        common = {"agent": agent, "auth": rt.salted(bearer), "src": src, "http": request.method}
        if sid := request.headers.get("mcp-session-id"):
            common["session"] = rt.salted(sid)
        summaries = summarize_request(body) or [{"method": f"http:{request.method}"}]
        # Fail closed (rule 8): the call is forwarded only once it is in the chain.
        try:
            for s in summaries:
                await rt.record("mcp", phase="call", **common, **s)
        except ChainError:
            return web.Response(status=503)

        headers = {k: v for k, v in request.headers.items() if k.lower() in FORWARD_IN}
        headers["Authorization"] = f"Bearer {rt.ha_access_token()}"
        api = hass.config.api
        scheme = "https" if api and api.use_ssl else "http"
        port = api.port if api else 8123
        url = f"{scheme}://127.0.0.1:{port}{UPSTREAM_PATH}"
        session = async_get_clientsession(hass, verify_ssl=False)  # loopback only
        try:
            async with session.request(request.method, url, data=body or None, headers=headers,
                                       timeout=ClientTimeout(total=60), allow_redirects=False) as up:
                data = await up.content.read(MAX_RESPONSE + 1)
                status = up.status
                out = {k: v for k, v in up.headers.items() if k.lower() in FORWARD_OUT}
        except (ClientError, TimeoutError):
            status, data, out = 502, b"", {}
        if len(data) > MAX_RESPONSE:
            status, data, out = 502, b"", {}
        result = summarize_response(out.get("Content-Type", out.get("content-type", "")), data)
        try:
            await rt.record("mcp", phase="result", agent=agent, status=status,
                            rpc_ids=[s["rpc_id"] for s in summaries if "rpc_id" in s],
                            ms=round((time.perf_counter() - t0) * 1000, 1), **result)
        except ChainError:
            # The action already happened in Home Assistant; the agent does
            # not get its result, and the next call is refused.
            return web.Response(status=503)
        return web.Response(status=status, body=data, headers=out)


class ResourceMetaView(HomeAssistantView):
    url = f"{BASE}/oauth-protected-resource"
    name = "api:rosmarops_witness:prm"
    requires_auth = False

    async def get(self, request):
        base = _base(request)
        return self.json({"resource": f"{base}/mcp", "authorization_servers": [base],
                          "bearer_methods_supported": ["header"]})


class AuthServerMetaView(HomeAssistantView):
    # RFC 8414 path insertion for the issuer https://host/api/rosmarops_witness
    url = f"/.well-known/oauth-authorization-server{BASE}"
    name = "api:rosmarops_witness:asm"
    requires_auth = False

    async def get(self, request):
        base = _base(request)
        return self.json({"issuer": base, "authorization_endpoint": f"{base}/authorize",
                          "token_endpoint": f"{base}/token", "registration_endpoint": f"{base}/register",
                          "grant_types_supported": ["authorization_code", "refresh_token"],
                          "token_endpoint_auth_methods_supported": ["none"],
                          "code_challenge_methods_supported": ["S256"],
                          "response_types_supported": ["code"]})


class RegisterView(HomeAssistantView):
    """RFC 7591 dynamic registration, public clients only."""
    url = f"{BASE}/register"
    name = "api:rosmarops_witness:register"
    requires_auth = False

    async def post(self, request):
        rt = _rt(request.app["hass"])
        if rt is None:
            return web.Response(status=503)
        try:
            meta = json.loads(await request.content.read(16_384))
        except ValueError:
            meta = None
        out = rt.auth.register(meta) if isinstance(meta, dict) else None
        if out is None:
            return self.json({"error": "invalid_client_metadata"}, status_code=400)
        await rt.save()
        return self.json(out, status_code=201)


class AuthorizeView(HomeAssistantView):
    """The agent's browser lands here; the person approves in Home Assistant."""
    url = f"{BASE}/authorize"
    name = "api:rosmarops_witness:authorize"
    requires_auth = False

    async def get(self, request):
        hass = request.app["hass"]
        rt = _rt(hass)
        if rt is None:
            return web.Response(status=503)
        p = rt.auth.start(dict(request.query), time.time())
        if p is None:
            return _page("page_title", f"<p>{msg('authorize_invalid')}</p>", status=400)
        ir.async_create_issue(hass, DOMAIN, f"approve_{p['request']}", is_fixable=True,
                              severity=ir.IssueSeverity.WARNING, translation_key="approve_agent",
                              translation_placeholders={"agent": p["name"], "code": p["code"]},
                              data={"request": p["request"]})
        return _waiting(request, p["request"], p["name"], p["code"])


def _waiting(request, rid: str, name: str, code: str) -> web.Response:
    wait = f"{BASE}/authorize/wait?{urlencode({'r': rid})}"
    body = (f"<p>{msg('authorize_waiting', agent=name)}</p>"
            f"<p><b>{html.escape(code)}</b></p><p>{msg('authorize_compare')}</p>")
    return _page("page_title", body, refresh=wait)


class AuthorizeWaitView(HomeAssistantView):
    url = f"{BASE}/authorize/wait"
    name = "api:rosmarops_witness:authorize_wait"
    requires_auth = False

    async def get(self, request):
        hass = request.app["hass"]
        rt = _rt(hass)
        if rt is None:
            return web.Response(status=503)
        rid = request.query.get("r", "")
        p = rt.auth.pending.get(rid)
        if p is not None and p["decision"] is None:
            if p["exp"] < time.time():
                rt.auth.pending.pop(rid, None)
                ir.async_delete_issue(hass, DOMAIN, f"approve_{rid}")
                return _page("page_title", f"<p>{msg('authorize_expired')}</p>", status=400)
            return _waiting(request, rid, p["name"], p["code"])
        done = rt.auth.issue_code(rid, time.time())
        if done is None:
            return _page("page_title", f"<p>{msg('authorize_expired')}</p>", status=400)
        target, code = done
        ir.async_delete_issue(hass, DOMAIN, f"approve_{rid}")
        query = {"code": code} if code else {"error": "access_denied"}
        if target["state"]:
            query["state"] = target["state"]
        sep = "&" if "?" in target["redirect_uri"] else "?"
        raise web.HTTPFound(target["redirect_uri"] + sep + urlencode(query))


class TokenView(HomeAssistantView):
    url = f"{BASE}/token"
    name = "api:rosmarops_witness:token"
    requires_auth = False

    async def post(self, request):
        rt = _rt(request.app["hass"])
        if rt is None:
            return web.Response(status=503)
        src = request.remote or "?"
        form = {k: v for k, v in (await request.post()).items() if isinstance(v, str)}
        out = rt.auth.exchange(form, time.time())
        # Same rule as for calls: a valid code or refresh token always passes.
        if out is None and rt.limiter.blocked(src):
            await rt.refused("rate_limited", src)
            return web.Response(status=429, headers={"Retry-After": str(rt.limiter.retry_after(src))})
        if out is None:
            count, blocked = rt.limiter.fail(src)
            await rt.refused("bad_grant", src, count=count, blocked=blocked)
            return self.json({"error": "invalid_grant"}, status_code=400)
        agent = out.pop("agent")
        await rt.save()
        try:
            await rt.record("admin", event="token_issued", agent=agent, grant=form.get("grant_type"))
        except ChainError:
            pass
        return web.Response(text=json.dumps(out), content_type="application/json",
                            headers={"Cache-Control": "no-store", "Pragma": "no-cache"})


ALL_VIEWS = (McpView, ResourceMetaView, AuthServerMetaView, RegisterView, AuthorizeView,
             AuthorizeWaitView, TokenView)
