"""Running the witness sender inside Home Assistant.

Every BEAT_SECONDS it sends the latest record of the chain; at start and seal
it sends at once. Problems become Home Assistant repairs (text from the
catalog); none of them stops the mediator.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from pathlib import Path

from aiohttp import ClientError, ClientTimeout
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from . import witness as w
from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)
UNREACHABLE_AFTER_SECONDS = 1800
KEYS_FILE = Path(__file__).parent / "witness_keys.json"


class Sender:
    def __init__(self, hass, rt, keys: dict, receipts: w.ReceiptLog):
        self.hass, self.rt, self.keys, self.receipts = hass, rt, keys, receipts
        self.last_ok = time.monotonic()
        self.lock = asyncio.Lock()
        self.latest_app_time: int | None = None

    @classmethod
    async def create(cls, hass, rt) -> "Sender":
        keys = await hass.async_add_executor_job(w.load_keys, KEYS_FILE)
        receipts = await hass.async_add_executor_job(w.ReceiptLog, rt.folder / "receipts.jsonl")
        return cls(hass, rt, keys, receipts)

    async def _post(self, path: str, body: dict, timeout: float = w.TIMEOUT_SECONDS):
        session = async_get_clientsession(self.hass)  # standard TLS verification
        async with session.post(w.APP + path, json=body, allow_redirects=False,
                                timeout=ClientTimeout(total=timeout)) as resp:
            raw = await resp.content.read(w.MAX_ANSWER + 1)
            if len(raw) > w.MAX_ANSWER:
                return resp.status, None
            try:
                return resp.status, json.loads(raw) if raw else None
            except ValueError:
                return resp.status, None

    def _issue(self, key: str, severity=ir.IssueSeverity.WARNING, **placeholders):
        ir.async_create_issue(self.hass, DOMAIN, key, is_fixable=False, severity=severity,
                              translation_key=key, translation_placeholders=placeholders or None)

    def _clear(self, key: str):
        ir.async_delete_issue(self.hass, DOMAIN, key)

    async def tick(self, _now=None, timeout: float = w.TIMEOUT_SECONDS) -> str:
        """One send. Returns a short status code (used by tests and the bench)."""
        async with self.lock:
            try:
                return await self._tick(timeout)
            except (ClientError, TimeoutError, OSError) as err:
                _LOGGER.debug("witness not reached: %s", type(err).__name__)
                if time.monotonic() - self.last_ok > UNREACHABLE_AFTER_SECONDS:
                    self._issue("witness_unreachable")
                return "unreachable"

    async def _tick(self, timeout: float) -> str:
        rt = self.rt
        if rt.witness_delete_pending:
            status, _ = await self._post(w.DELETE, w.delete_request(rt.install_key, rt.install_id, _ms()), timeout)
            if status not in (200, 404):
                return f"delete_{status}"
            rt.witness_delete_pending, rt.witness_known = False, False
            await rt.save()
        chain = rt.chain
        if chain.seq == 0:
            return "empty"
        sent = w.head_request(rt.install_key, rt.install_id, chain.seq, chain.head,
                              w.witness_kind(chain.kind), _ms(), first=not rt.witness_known)
        status, answer = await self._post(w.HEADS, sent, timeout)
        if status == 401 and rt.witness_known:
            # The app no longer knows this installation (deleted, or its 180
            # days passed with no beat): introduce it again next time.
            rt.witness_known = False
            await rt.save()
            return "unknown_again"
        if status == 409 and isinstance(answer, dict):
            if answer.get("error") == "fork":
                # The witness holds a different head for this sequence: the
                # local chain was rewritten, or another box uses this id.
                self._issue("witness_fork", ir.IssueSeverity.ERROR, seq=str(chain.seq))
                return "fork"
            self._issue("witness_behind", latest=str(answer.get("latest_seq")))
            return "behind"
        if status != 200 or not isinstance(answer, dict):
            return f"http_{status}"
        self.last_ok = time.monotonic()
        self._clear("witness_unreachable")
        if not rt.witness_known:
            rt.witness_known = True
            await rt.save()
        problem = w.check_receipt(answer, sent, self.keys)
        if problem:
            self._issue("witness_receipt", detail=problem)
            # Kept anyway: verify will show it, and it may be a key published after this version.
        await self.hass.async_add_executor_job(self.receipts.keep, answer)
        self.latest_app_time = answer["receipt"].get("received_at")
        return problem or "ok"

    async def heads(self, since_seq: int = 0) -> dict | None:
        """What the app holds for this installation, for verify."""
        rt, out, last_beat = self.rt, [], None
        while True:
            status, answer = await self._post(w.LIST, w.list_request(rt.install_key, rt.install_id, since_seq, _ms()))
            if status != 200 or not isinstance(answer, dict):
                return None
            page = answer.get("heads", [])
            out.extend(page)
            last_beat = answer.get("last_beat_at")
            if not answer.get("more") or not page:
                return {"heads": out, "last_beat_at": last_beat}
            since_seq = page[-1]["seq"] + 1


def _ms() -> int:
    return int(time.time() * 1000)
