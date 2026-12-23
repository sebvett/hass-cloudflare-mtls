"""Button entities for Cloudflare mTLS."""

from __future__ import annotations

from homeassistant.components.button import ButtonEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import CertManager
from .const import DOMAIN, SIGNAL_CERTS_UPDATED, STANDALONE_PREFIX
from .sensor import device_info_for_key


async def async_setup_entry(
    hass: HomeAssistant, entry: ConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    manager: CertManager = hass.data[DOMAIN]
    tracked: dict[str, tuple[IssueCertButton, RevokeCertButton]] = {}

    @callback
    def _sync_entities() -> None:
        desired: set[str] = set(manager.mobile_entries()) | set(manager.standalone_certs())
        to_add: list[ButtonEntity] = []
        for key in sorted(desired - set(tracked)):
            if info := device_info_for_key(hass, manager, key):
                pair = (
                    IssueCertButton(manager, entry, key, info),
                    RevokeCertButton(manager, entry, key, info),
                )
                tracked[key] = pair
                to_add.extend(pair)
        if to_add:
            async_add_entities(to_add)

        ent_reg = er.async_get(hass)
        for key in list(set(tracked) - desired):
            for entity in tracked.pop(key):
                if entity.entity_id and ent_reg.async_get(entity.entity_id):
                    ent_reg.async_remove(entity.entity_id)

    _sync_entities()
    entry.async_on_unload(async_dispatcher_connect(hass, SIGNAL_CERTS_UPDATED, _sync_entities))


class IssueCertButton(ButtonEntity):
    """Issue or re-issue an mTLS client certificate for this device."""

    _attr_has_entity_name = True
    _attr_translation_key = "issue_certificate"
    _attr_icon = "mdi:certificate-outline"
    _attr_entity_category = EntityCategory.CONFIG

    def __init__(
        self, manager: CertManager, entry: ConfigEntry, key: str, device_info: DeviceInfo
    ) -> None:
        self._manager = manager
        self._key = key
        self._attr_unique_id = f"{entry.entry_id}_{key}_issue_cert"
        self._attr_device_info = device_info

    async def async_press(self) -> None:
        if self._key.startswith(STANDALONE_PREFIX):
            cert = self._manager.data["certs"].get(self._key)
            name = cert["title"] if cert else "Device"
            _k, url, password = await self._manager.async_issue_standalone(name, existing_key=self._key)
            await self._manager._async_persistent_link(name, url, password)
            return
        if mobile_entry := self._manager.mobile_entries().get(self._key):
            url = await self._manager.async_issue(mobile_entry)
            await self._manager._async_persistent_link(mobile_entry.title, url, pushed_to_phone=True)


class RevokeCertButton(ButtonEntity):
    """Revoke this device's mTLS client certificate in Cloudflare."""

    _attr_has_entity_name = True
    _attr_translation_key = "revoke_certificate"
    _attr_icon = "mdi:shield-remove"
    _attr_entity_category = EntityCategory.CONFIG

    def __init__(
        self, manager: CertManager, entry: ConfigEntry, key: str, device_info: DeviceInfo
    ) -> None:
        self._manager = manager
        self._key = key
        self._attr_unique_id = f"{entry.entry_id}_{key}_revoke_cert"
        self._attr_device_info = device_info

    async def async_press(self) -> None:
        await self._manager.async_revoke(self._key)
