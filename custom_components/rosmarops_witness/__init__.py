"""RosmarOps Witness: an MCP mediator with a tamper-evident record, as a
Home Assistant integration.

It runs inside Home Assistant, with all of Home Assistant's permissions, and
its code is open (rule F3, «Integración de Home Assistant»).

What it does:
- serves `/api/rosmarops_witness/mcp` and checks its own credential (an agent
  key or the mediator's own OAuth), never Home Assistant's;
- forwards each allowed MCP message to Home Assistant's `/api/mcp/assist`
  as its own non-admin, local-only system user, whose token stays in memory;
- writes every message to a local hash chain first, and refuses the call if
  it cannot (fail closed);
- limits failed credentials per address (10 in 10 minutes);
- `rosmarops_witness.verify` checks the chain.

What it never does: give an agent any Home Assistant token, keep arguments
other than the named entity and area, keep responses, or send anything off
this Home Assistant (the witness sender comes with witness.v1).
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from homeassistant.auth.const import GROUP_ID_USER
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, ServiceCall, ServiceResponse, SupportsResponse
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.storage import Store

from . import verify as verify_mod
from .chain import ChainError
from .const import DOMAIN, RETENTION_DAYS, STORE_KEY, STORE_VERSION, SYSTEM_USER_NAME
from .runtime import Runtime, now_ms
from .views import ALL_VIEWS

VIEWS_KEY = f"{DOMAIN}_views"


async def _ensure_user(hass: HomeAssistant, entry: ConfigEntry, rt: Runtime) -> None:
    """The mediator's own Home Assistant user (rule 2): non-admin, local-only,
    system-generated (it cannot sign in with a password), used by nobody else."""
    user = None
    if uid := entry.data.get("user_id"):
        user = await hass.auth.async_get_user(uid)
    if user is None:
        user = await hass.auth.async_create_system_user(
            SYSTEM_USER_NAME, group_ids=[GROUP_ID_USER], local_only=True)
        hass.config_entries.async_update_entry(entry, data={**entry.data, "user_id": user.id})
    elif user.name != SYSTEM_USER_NAME:
        await hass.auth.async_update_user(user, name=SYSTEM_USER_NAME)
    tokens = list(user.refresh_tokens.values())
    rt.refresh_token = tokens[0] if tokens else await hass.auth.async_create_refresh_token(user)


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    folder = Path(hass.config.path(DOMAIN))
    await hass.async_add_executor_job(lambda: folder.mkdir(mode=0o700, exist_ok=True))
    try:
        rt = await Runtime.load(hass, folder)
    except ChainError as err:
        # A chain that does not check out is not overwritten or repaired: the
        # mediator stays off until the person looks (verify) and decides.
        ir.async_create_issue(hass, DOMAIN, "chain_broken", is_fixable=False,
                              severity=ir.IssueSeverity.ERROR, translation_key="chain_broken",
                              translation_placeholders={"detail": str(err)})
        return False
    await _ensure_user(hass, entry, rt)

    # Approvals pending before a restart are gone (they live in memory).
    for issue_id in [i for (d, i) in ir.async_get(hass).issues if d == DOMAIN and i.startswith("approve_")]:
        ir.async_delete_issue(hass, DOMAIN, issue_id)

    await rt.record("start", engine="0.1.0")
    hass.data[DOMAIN] = rt
    if not hass.data.get(VIEWS_KEY):
        for view in ALL_VIEWS:
            hass.http.register_view(view())
        hass.data[VIEWS_KEY] = True

    async def _prune(_now=None):
        async with rt.lock:
            await hass.async_add_executor_job(rt.chain.prune, now_ms(), RETENTION_DAYS)

    await _prune()
    entry.async_on_unload(async_track_time_interval(hass, _prune, dt.timedelta(hours=6)))

    async def _verify(call: ServiceCall) -> ServiceResponse:
        summary, _ = await hass.async_add_executor_job(verify_mod.check_chain, rt.chain.dir)
        return {"ok": not summary["problems"], "install_id": rt.install_id, "chain": summary}

    hass.services.async_register(DOMAIN, "verify", _verify, supports_response=SupportsResponse.ONLY)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    rt: Runtime | None = hass.data.pop(DOMAIN, None)
    hass.services.async_remove(DOMAIN, "verify")
    if rt is not None:
        try:
            await rt.record("seal")
        except ChainError:
            pass
    return True


async def async_remove_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Deactivating (rule 9): the mediator's Home Assistant user goes, and with
    it its token; the agents' keys and tokens go. The chain stays on disk until
    the person deletes it: it is their evidence."""
    if uid := entry.data.get("user_id"):
        if user := await hass.auth.async_get_user(uid):
            await hass.auth.async_remove_user(user)
    store = Store(hass, STORE_VERSION, STORE_KEY, private=True, atomic_writes=True)
    data = await store.async_load()
    if data:
        # The installation id and salt stay with the chain they belong to.
        await store.async_save({**data, "auth": {}})
