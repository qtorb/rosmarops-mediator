"""Setting up the mediator, and managing agents from Home Assistant.

Only administrators reach these screens (Home Assistant's rule for
integrations). Text comes from translations/en.json.
"""

from __future__ import annotations

from typing import Any

import voluptuous as vol
from homeassistant import config_entries
from homeassistant.core import callback
from homeassistant.helpers import config_validation as cv

from .chain import ChainError
from .const import DOMAIN


class WitnessConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input: dict[str, Any] | None = None):
        if user_input is not None:
            return self.async_create_entry(title="RosmarOps Witness", data={})
        return self.async_show_form(step_id="user", data_schema=vol.Schema({}))

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return WitnessOptionsFlow()


class WitnessOptionsFlow(config_entries.OptionsFlow):
    def _rt(self):
        return self.hass.data.get(DOMAIN)

    async def async_step_init(self, user_input=None):
        if self._rt() is None:
            return self.async_abort(reason="not_running")
        return self.async_show_menu(step_id="init", menu_options=["add_agent", "revoke_agent", "delete_chain"])

    async def async_step_add_agent(self, user_input=None):
        if user_input is not None:
            rt = self._rt()
            aid, key = rt.auth.add_key_agent(user_input["name"])
            await rt.save()
            try:
                await rt.record("admin", event="agent_added", agent=aid, how="key")
            except ChainError:
                pass
            # Shown once: only its hash is kept.
            self._shown = {"agent": user_input["name"], "key": key}
            return await self.async_step_show_key()
        return self.async_show_form(step_id="add_agent", data_schema=vol.Schema({
            vol.Required("name"): vol.All(str, vol.Length(min=1, max=64))}))

    async def async_step_show_key(self, user_input=None):
        if user_input is not None:
            self._shown = None
            return self.async_create_entry(data=dict(self.config_entry.options))
        return self.async_show_form(step_id="show_key", data_schema=vol.Schema({}),
                                    description_placeholders=self._shown)

    async def async_step_revoke_agent(self, user_input=None):
        rt = self._rt()
        agents = {aid: f"{a['name']} ({aid})" for aid, a in rt.auth.agents.items()}
        if not agents:
            return self.async_abort(reason="no_agents")
        if user_input is not None:
            for aid in user_input["agents"]:
                rt.auth.revoke(aid)
                try:
                    await rt.record("admin", event="agent_revoked", agent=aid)
                except ChainError:
                    pass
            await rt.save()
            return self.async_create_entry(data=dict(self.config_entry.options))
        return self.async_show_form(step_id="revoke_agent", data_schema=vol.Schema({
            vol.Required("agents"): cv.multi_select(agents)}))

    async def async_step_delete_chain(self, user_input=None):
        if user_input is not None:
            if user_input.get("confirm"):
                rt = self._rt()
                async with rt.lock:
                    await self.hass.async_add_executor_job(rt.chain.delete_all)
                    await self.hass.async_add_executor_job(
                        lambda: (rt.folder / "receipts.jsonl").unlink(missing_ok=True))
                if rt.witness_known:
                    # Rule 9: the app deletes this installation's heads too.
                    # The sender asks before it sends anything new.
                    rt.witness_delete_pending = True
                    await rt.save()
                await rt.record("start", engine="0.1.0", after="deleted")
            return self.async_create_entry(data=dict(self.config_entry.options))
        return self.async_show_form(step_id="delete_chain", data_schema=vol.Schema({
            vol.Required("confirm", default=False): bool}))
