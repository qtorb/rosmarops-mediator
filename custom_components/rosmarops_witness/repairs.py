"""The person approves or denies an agent's sign-in here (Settings, Repairs).

The repair shows the agent's name and a code; the agent's sign-in page shows
the same code. Approving binds a new agent to that request; denying sends the
agent back with access_denied.
"""

from __future__ import annotations

from homeassistant.components.repairs import RepairsFlow

from .chain import ChainError
from .const import DOMAIN


class ApproveAgentFlow(RepairsFlow):
    def __init__(self, request: str):
        self.request = request

    async def async_step_init(self, user_input=None):
        rt = self.hass.data.get(DOMAIN)
        p = rt.auth.pending.get(self.request) if rt else None
        if p is None or p["decision"] is not None:
            return self.async_abort(reason="expired")
        return self.async_show_menu(step_id="init", menu_options=["approve", "deny"],
                                    description_placeholders={"agent": p["name"], "code": p["code"]})

    async def _decide(self, approve: bool):
        rt = self.hass.data.get(DOMAIN)
        if rt is None or self.request not in rt.auth.pending:
            return self.async_abort(reason="expired")
        aid = rt.auth.decide(self.request, approve)
        await rt.save()
        try:
            await rt.record("admin", event="agent_approved" if approve else "agent_denied",
                            agent=aid, how="oauth", client=rt.auth.pending[self.request]["name"])
        except ChainError:
            pass
        return self.async_create_entry(data={})

    async def async_step_approve(self, user_input=None):
        return await self._decide(True)

    async def async_step_deny(self, user_input=None):
        return await self._decide(False)


async def async_create_fix_flow(hass, issue_id: str, data: dict | None) -> RepairsFlow:
    return ApproveAgentFlow((data or {}).get("request", ""))
