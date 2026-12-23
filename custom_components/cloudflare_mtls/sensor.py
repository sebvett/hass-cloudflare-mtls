"""Sensor entities for Cloudflare mTLS."""

from __future__ import annotations

from typing import Any

from homeassistant.components.sensor import SensorEntity, SensorStateClass
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import device_registry as dr, entity_registry as er
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.util import dt as dt_util

from . import CertManager
from .const import CONF_HOSTNAME, DOMAIN, SIGNAL_CERTS_UPDATED, STANDALONE_PREFIX


def device_info_for_key(hass: HomeAssistant, manager: CertManager, key: str) -> DeviceInfo | None:
    """Return DeviceInfo attaching to an existing mobile_app device or a standalone cert device."""
    if key.startswith(STANDALONE_PREFIX):
        cert = manager.data["certs"].get(key)
        if not cert:
            return None
        return DeviceInfo(
            identifiers={(DOMAIN, key)},
            name=cert["title"],
            manufacturer="Cloudflare mTLS",
            model="Client Certificate",
        )
    dev_reg = dr.async_get(hass)
    devices = dr.async_entries_for_config_entry(dev_reg, key)
    if not devices or not devices[0].identifiers:
        return None
    dev = devices[0]
    mobile_entry = manager.mobile_entries().get(key)
    name = dev.name_by_user or dev.name or (mobile_entry.title if mobile_entry else None)
    return DeviceInfo(identifiers=dev.identifiers, name=name)


def service_device_info(entry: ConfigEntry) -> DeviceInfo:
    """Return DeviceInfo for the Cloudflare mTLS service itself."""
    return DeviceInfo(
        identifiers={(DOMAIN, entry.entry_id)},
        name=f"Cloudflare mTLS ({entry.data.get(CONF_HOSTNAME, entry.title)})",
        manufacturer="Cloudflare",
        model="mTLS",
        entry_type=DeviceEntryType.SERVICE,
    )


async def async_setup_entry(
    hass: HomeAssistant, entry: ConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    manager: CertManager = hass.data[DOMAIN]
    tracked: dict[str, DeviceCertSensor] = {}
    async_add_entities([ActiveCertificatesSensor(manager, entry)])

    @callback
    def _sync_entities() -> None:
        desired: set[str] = set(manager.mobile_entries()) | set(manager.standalone_certs())
        to_add: list[DeviceCertSensor] = []
        for key in sorted(desired - set(tracked)):
            if info := device_info_for_key(hass, manager, key):
                entity = DeviceCertSensor(manager, entry, key, info)
                tracked[key] = entity
                to_add.append(entity)
        if to_add:
            async_add_entities(to_add)

        ent_reg = er.async_get(hass)
        for key in list(set(tracked) - desired):
            entity = tracked.pop(key)
            if entity.entity_id and ent_reg.async_get(entity.entity_id):
                ent_reg.async_remove(entity.entity_id)

    _sync_entities()
    entry.async_on_unload(async_dispatcher_connect(hass, SIGNAL_CERTS_UPDATED, _sync_entities))


class ActiveCertificatesSensor(SensorEntity):
    """Total number of active mTLS certificates managed by this integration."""

    _attr_has_entity_name = True
    _attr_translation_key = "active_certificates"
    _attr_icon = "mdi:certificate"
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, manager: CertManager, entry: ConfigEntry) -> None:
        self._manager = manager
        self._entry = entry
        self._attr_unique_id = f"{entry.entry_id}_active_certificates"
        self._attr_device_info = service_device_info(entry)

    async def async_added_to_hass(self) -> None:
        self.async_on_remove(
            async_dispatcher_connect(self.hass, SIGNAL_CERTS_UPDATED, self.async_write_ha_state)
        )

    @property
    def native_value(self) -> int:
        return len(self._manager.data["certs"])

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {
            "hostname": self._entry.data.get(CONF_HOSTNAME),
            "pending_downloads": len(self._manager.data["links"]),
            "certificates": [
                {
                    "name": cert["title"],
                    "kind": cert.get("kind", "mobile_app"),
                    "certificate_id": cert["cf_id"],
                }
                for cert in self._manager.data["certs"].values()
            ],
        }


class DeviceCertSensor(SensorEntity):
    """Status of a single device's mTLS client certificate."""

    _attr_has_entity_name = True
    _attr_translation_key = "certificate_status"
    _attr_icon = "mdi:shield-key"
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(
        self, manager: CertManager, entry: ConfigEntry, key: str, device_info: DeviceInfo
    ) -> None:
        self._manager = manager
        self._key = key
        self._attr_unique_id = f"{entry.entry_id}_{key}_cert_status"
        self._attr_device_info = device_info

    async def async_added_to_hass(self) -> None:
        self.async_on_remove(
            async_dispatcher_connect(self.hass, SIGNAL_CERTS_UPDATED, self.async_write_ha_state)
        )

    @property
    def native_value(self) -> str:
        links = self._manager.pending_links_for(self._key)
        if links:
            return "pending_download"
        if self._key in self._manager.data["certs"]:
            return "active"
        return "none"

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        cert = self._manager.data["certs"].get(self._key)
        links = self._manager.pending_links_for(self._key)
        attrs: dict[str, Any] = {}
        if cert:
            attrs["certificate_id"] = cert["cf_id"]
            attrs["issued"] = dt_util.as_local(dt_util.utc_from_timestamp(cert["issued"])).isoformat()
            if cert.get("previous_cf_id"):
                attrs["replaces_previous"] = True
        if links:
            token = links[0][0]
            if url := self._manager.try_link_url(token):
                attrs["enroll_url"] = url
        return attrs
