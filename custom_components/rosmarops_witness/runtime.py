"""The running mediator: credentials, attempt limit, chain and the Home
Assistant user it acts as. One instance per Home Assistant."""

from __future__ import annotations

import asyncio
import hashlib
import secrets
import time
from pathlib import Path

from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store

from .auth import Auth
from .chain import Chain
from .const import MAX_FAILS, STORE_KEY, STORE_VERSION, WINDOW_SECONDS
from .limiter import Limiter
from .witness import InstallKey

def now_ms() -> int:
    return int(time.time() * 1000)


class Runtime:
    def __init__(self, hass: HomeAssistant, folder: Path, store: Store, data: dict):
        self.hass, self.folder, self.store = hass, folder, store
        self.install_id: str = data["install_id"]
        self.salt: str = data["salt"]
        # Witness state: this installation's signing key (generated here, never
        # sent), whether the app already knows its public key, and a deletion
        # the app has not confirmed yet.
        self.install_key = InstallKey(data.get("install_key"))
        self.witness_known: bool = data.get("witness_known", False)
        self.witness_delete_pending: bool = data.get("witness_delete_pending", False)
        self.auth = Auth(data.get("auth"))
        self.limiter = Limiter(MAX_FAILS, WINDOW_SECONDS)
        self.chain: Chain | None = None
        self.lock = asyncio.Lock()
        self.sender = None             # the witness sender, when it is on
        self.refresh_token = None      # Home Assistant refresh token of the mediator's user
        self._access: tuple[str, float] | None = None
        self._refused_logged: dict[str, float] = {}

    @classmethod
    async def load(cls, hass: HomeAssistant, folder: Path) -> "Runtime":
        store = Store(hass, STORE_VERSION, STORE_KEY, private=True, atomic_writes=True)
        data = await store.async_load() or {}
        if "install_id" not in data:
            data = {"install_id": secrets.token_hex(16), "salt": secrets.token_hex(16), "auth": {}}
            await store.async_save(data)
        rt = cls(hass, folder, store, data)
        if "install_key" not in data:
            await rt.save()
        rt.chain = await hass.async_add_executor_job(Chain, folder / "chain")
        return rt

    async def save(self) -> None:
        await self.store.async_save({"install_id": self.install_id, "salt": self.salt,
                                     "install_key": self.install_key.private_b64u(),
                                     "witness_known": self.witness_known,
                                     "witness_delete_pending": self.witness_delete_pending,
                                     "auth": self.auth.dump()})

    def salted(self, value: str) -> str:
        return hashlib.sha256((self.salt + value).encode()).hexdigest()[:16]

    async def record(self, kind: str, **fields) -> dict:
        """Append to the chain. Raises ChainError: the caller must not forward."""
        async with self.lock:
            return await self.hass.async_add_executor_job(
                lambda: self.chain.append(kind, now_ms(), **fields))

    async def refused(self, reason: str, src: str, **fields) -> None:
        """A refusal goes in the chain, but at most once per address and
        reason per window once the address is blocked, so a flood cannot
        fill the disk."""
        key = f"{reason}:{src}"
        last = self._refused_logged.get(key)
        t = time.monotonic()
        if reason == "rate_limited" and last and t - last < WINDOW_SECONDS:
            return
        self._refused_logged[key] = t
        if len(self._refused_logged) > 10_000:
            self._refused_logged.clear()
        try:
            await self.record("refused", reason=reason, src=self.salted(src), **fields)
        except Exception:  # noqa: BLE001 - a refusal is refused even if it cannot be logged
            pass

    def ha_access_token(self) -> str:
        """A short-lived Home Assistant access token for the mediator's own
        user. Kept in memory only, renewed before it expires; never given to
        any agent (CTO-87 H7)."""
        tok = self._access
        if tok is None or tok[1] < time.monotonic():
            value = self.hass.auth.async_create_access_token(self.refresh_token, "127.0.0.1")
            self._access = (value, time.monotonic() + 25 * 60)  # Home Assistant's lifetime is 30 min
        return self._access[0]
