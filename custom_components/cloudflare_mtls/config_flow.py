"""Config flow and mTLS management portal (options flow) for Cloudflare mTLS."""

from __future__ import annotations

import re
from typing import Any

import voluptuous as vol

from homeassistant.config_entries import ConfigEntry, ConfigFlow, ConfigFlowResult, OptionsFlow
from homeassistant.core import callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.network import NoURLAvailableError, get_url
from homeassistant.helpers.selector import (
    BooleanSelector,
    SelectOptionDict,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from . import CertManager, async_probe_host, check_ha_network
from .cloudflare import Capabilities, CloudflareApi, CloudflareError, setup_token_url
from .const import (
    CONF_ACCOUNT_ID,
    CONF_API_TOKEN,
    CONF_HOSTNAME,
    CONF_ZONE_ID,
    CONF_ZONE_NAME,
    DOMAIN,
    PENDING_SETUP_KEY,
    STANDALONE_PREFIX,
)

NO_TUNNEL = "none"
PASSWORD = TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))
HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")


def normalize_host(raw: str, zone: str | None) -> tuple[str, str | None]:
    """Normalize a hostname and validate syntax + zone membership."""
    host = raw.strip().lower().rstrip(".")
    if not host or len(host) > 253 or not HOST_RE.match(host):
        return host, "invalid_host"
    if zone and host != zone and not host.endswith("." + zone):
        return host, "not_in_zone"
    return host, None


class CloudflareMtlsConfigFlow(ConfigFlow, domain=DOMAIN):
    """Token, zone, then the automatic or the manual path."""

    VERSION = 1

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        return CloudflareMtlsOptionsFlow()

    def __init__(self) -> None:
        self._token = ""
        self._zones: list[dict[str, Any]] = []
        self._zone: dict[str, Any] = {}
        self._caps = Capabilities()
        self._host = ""
        self._report: list[str] = []

    def _api(self, token: str | None = None) -> CloudflareApi:
        return CloudflareApi(async_get_clientsession(self.hass), token or self._token)

    @property
    def _account_id(self) -> str | None:
        return self._zone.get("account", {}).get("id")

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            self._token = user_input[CONF_API_TOKEN]
            try:
                self._zones = await self._api().zones()
            except CloudflareError:
                errors["base"] = "invalid_auth"
            else:
                if not self._zones:
                    errors["base"] = "no_zones"
                elif len(self._zones) == 1:
                    return await self._async_pick_zone(self._zones[0])
                else:
                    return await self.async_step_zone()
        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema({vol.Required(CONF_API_TOKEN): PASSWORD}),
            errors=errors,
            description_placeholders={"setup_url": setup_token_url()},
        )

    async def async_step_zone(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if user_input is not None:
            return await self._async_pick_zone(next(z for z in self._zones if z["id"] == user_input[CONF_ZONE_ID]))
        options = [SelectOptionDict(value=z["id"], label=z["name"]) for z in self._zones]
        return self.async_show_form(
            step_id="zone",
            data_schema=vol.Schema({vol.Required(CONF_ZONE_ID): SelectSelector(SelectSelectorConfig(options=options))}),
        )

    async def _async_pick_zone(self, zone: dict[str, Any]) -> ConfigFlowResult:
        self._zone = zone
        await self.async_set_unique_id(zone["id"])
        self._abort_if_unique_id_configured()
        self._caps = await self._api().capabilities(zone["id"], self._account_id, len(self._zones))
        if not self._caps.certs:
            return self.async_abort(reason="missing_certs")
        if self._caps.hosts and self._caps.waf:
            return await self.async_step_automatic()
        return await self.async_step_manual()

    def _check_host(self, user_input: dict[str, Any]) -> str | None:
        self._host, err = normalize_host(user_input[CONF_HOSTNAME], self._zone.get("name"))
        return err

    def _create(self) -> ConfigFlowResult:
        return self.async_create_entry(
            title=self._host,
            data={
                CONF_API_TOKEN: self._token,
                CONF_ZONE_ID: self._zone["id"],
                CONF_ZONE_NAME: self._zone["name"],
                CONF_ACCOUNT_ID: self._account_id,
                CONF_HOSTNAME: self._host,
            },
        )

    async def async_step_automatic(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        caps, zone = self._caps, self._zone["name"]
        can_route = bool(caps.tunnels and caps.dns)
        errors: dict[str, str] = {}
        placeholders = {
            "zone": zone,
            "tunnel": " and, if you pick a tunnel, route the hostname through it" if can_route else "",
            "after": (
                f"restrict its own token to SSL and Certificates: Edit on {zone}"
                if caps.can_restrict
                else "ask you, in Repairs, to swap the token for a restricted one"
            ),
            "error": "",
        }
        if user_input is not None and not (error := self._check_host(user_input)):
            try:
                self._report = await self._async_configure(user_input)
            except CloudflareError as err:
                errors["base"] = "setup_failed"
                placeholders["error"] = str(err)
            else:
                self._report.append(await async_probe_host(self.hass, self._host))
                self._report.extend(check_ha_network(self.hass, self._host))
                return await self.async_step_finish()
        elif user_input is not None:
            errors[CONF_HOSTNAME] = error

        fields: dict[Any, Any] = {
            vol.Required(CONF_HOSTNAME, default=f"hass.{zone}"): str,
            vol.Required("block_mcp", default=True): BooleanSelector(),
        }
        if can_route:
            options = [SelectOptionDict(value=NO_TUNNEL, label="Don't change routing")] + [
                SelectOptionDict(value=t["id"], label=t["name"]) for t in caps.tunnels
            ]
            default = caps.tunnels[0]["id"] if len(caps.tunnels) == 1 else NO_TUNNEL
            fields[vol.Required("tunnel", default=default)] = SelectSelector(SelectSelectorConfig(options=options))
            fields[vol.Required("service", default=self._local_url())] = str
        return self.async_show_form(
            step_id="automatic",
            data_schema=self.add_suggested_values_to_schema(vol.Schema(fields), user_input or {}),
            errors=errors,
            description_placeholders=placeholders,
        )

    def _local_url(self) -> str:
        try:
            return get_url(self.hass, allow_external=False, allow_cloud=False, prefer_external=False)
        except NoURLAvailableError:
            return "http://homeassistant.local:8123"

    async def _async_configure(self, options: dict[str, Any]) -> list[str]:
        api, zone_id, host = self._api(), self._zone["id"], self._host
        report: list[str] = []
        await api.ensure_mtls_hostname(zone_id, host)
        report.append(f"✅ Client certificates required on `{host}`.")
        await api.ensure_waf_rule(zone_id, host, options.get("block_mcp", True))
        report.append(f"✅ WAF rule active on `{host}`.")
        if options.get("tunnel", NO_TUNNEL) != NO_TUNNEL:
            await api.ensure_tunnel_route(zone_id, self._account_id, options["tunnel"], host, options["service"].rstrip("/"))
            report.append(f"✅ Tunnel route and DNS record configured for `{host}`.")
        # Last, since it takes away the permissions the steps above need
        if self._caps.can_restrict:
            try:
                await api.restrict_self(self._account_id, zone_id)
                report.append(f"✅ API token restricted to **SSL and Certificates: Edit** on `{self._zone['name']}`.")
            except CloudflareError as err:
                report.append(f"⚠️ Could not auto-restrict the token ({err}); Repairs will help you swap it.")
        return report

    async def async_step_manual(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        zone = self._zone["name"]
        errors: dict[str, str] = {}
        if user_input is not None:
            if error := self._check_host(user_input):
                errors[CONF_HOSTNAME] = error
            else:
                self._report = await self._async_check_manual_setup()
                return await self.async_step_finish()
        return self.async_show_form(
            step_id="manual",
            data_schema=vol.Schema({vol.Required(CONF_HOSTNAME, default=f"hass.{zone}"): str}),
            errors=errors,
            description_placeholders={"zone": zone, "setup_url": setup_token_url()},
        )

    async def _async_check_manual_setup(self) -> list[str]:
        """Check what can be checked of a hand-made setup, fixing mTLS if the token may."""
        report: list[str] = []
        api, host = self._api(), self._host
        if self._caps.hosts:
            try:
                if await api.ensure_mtls_hostname(self._zone["id"], host):
                    report.append(f"✅ Client certificates were not required on {host}; they are now.")
                else:
                    report.append(f"✅ Cloudflare requires client certificates on {host}.")
            except CloudflareError as err:
                report.append(f"⚠️ Could not turn on client certificates for {host}: {err}")
        else:
            report.append("⚠️ This token can't see which hostnames require client certificates; check it in Cloudflare.")
        report.append(await async_probe_host(self.hass, host))
        report.extend(check_ha_network(self.hass, host))
        return report

    async def async_step_finish(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Show setup verification report and optionally issue certificates for existing devices."""
        if user_input is not None:
            issue_devices = user_input.get("issue_devices") or []
            this_name = (user_input.get("this_device_name") or "").strip()
            if issue_devices or this_name:
                self.hass.data[PENDING_SETUP_KEY] = {
                    "issue_devices": issue_devices,
                    "this_device_name": this_name or None,
                }
            return self._create()

        fields: dict[Any, Any] = {}
        mobile_apps = self.hass.config_entries.async_entries("mobile_app")
        if mobile_apps:
            options = [SelectOptionDict(value=e.entry_id, label=e.title) for e in mobile_apps]
            fields[vol.Optional("issue_devices", default=[])] = SelectSelector(
                SelectSelectorConfig(options=options, multiple=True, mode=SelectSelectorMode.LIST)
            )
        fields[vol.Optional("this_device_name", default="")] = TextSelector()

        return self.async_show_form(
            step_id="finish",
            data_schema=vol.Schema(fields),
            description_placeholders={"report": "\n".join(f"- {line}" for line in self._report)},
        )

    async def async_step_reconfigure(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        entry = self._get_reconfigure_entry()
        errors: dict[str, str] = {}
        if user_input is not None:
            host, host_err = normalize_host(user_input[CONF_HOSTNAME], entry.data.get(CONF_ZONE_NAME))
            if host_err:
                errors[CONF_HOSTNAME] = host_err
            else:
                token = (user_input.get(CONF_API_TOKEN) or "").strip() or entry.data[CONF_API_TOKEN]
                api = self._api(token)
                try:
                    await api.call("GET", f"/zones/{entry.data[CONF_ZONE_ID]}/client_certificates", params={"per_page": 5})
                except CloudflareError:
                    errors["base"] = "invalid_auth"
                else:
                    return self.async_update_reload_and_abort(
                        entry,
                        title=host,
                        data_updates={CONF_API_TOKEN: token, CONF_HOSTNAME: host},
                    )
        return self.async_show_form(
            step_id="reconfigure",
            data_schema=vol.Schema(
                {
                    vol.Optional(CONF_API_TOKEN, default=""): PASSWORD,
                    vol.Required(CONF_HOSTNAME, default=entry.data.get(CONF_HOSTNAME, "")): str,
                }
            ),
            errors=errors,
        )


class CloudflareMtlsOptionsFlow(OptionsFlow):
    """Native mTLS management portal under Settings → Devices & services → Cloudflare mTLS → Configure."""

    def __init__(self) -> None:
        self._link_summary = ""

    def _manager(self) -> CertManager | None:
        return self.hass.data.get(DOMAIN)

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if not self._manager():
            return self.async_abort(reason="not_loaded")
        return self.async_show_menu(
            step_id="init",
            menu_options=["this_device", "issue_app", "revoke", "adopt", "status"],
        )

    async def async_step_this_device(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        manager = self._manager()
        if not manager:
            return self.async_abort(reason="not_loaded")
        errors: dict[str, str] = {}
        placeholders = {"error": ""}
        if user_input is not None:
            name = user_input["name"].strip()
            try:
                _key, url, password = await manager.async_issue_standalone(name)
            except HomeAssistantError as err:
                errors["base"] = "action_failed"
                placeholders["error"] = str(err)
            else:
                rel = manager.link_path(url.rsplit("/", 1)[-1])
                self._link_summary = (
                    f"**{name}**\n\n"
                    f"- **Install link (LAN / VPN only):** [Open install page]({rel})\n"
                    f"- **Password:** `{password}`\n\n"
                    "Open the link on that device to download `hass.p12` and follow the OS/browser instructions."
                )
                return await self.async_step_link()
        return self.async_show_form(
            step_id="this_device",
            data_schema=vol.Schema({vol.Required("name", default="My browser"): str}),
            errors=errors,
            description_placeholders=placeholders,
        )

    async def async_step_issue_app(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        manager = self._manager()
        if not manager:
            return self.async_abort(reason="not_loaded")
        apps = manager.mobile_entries()
        if not apps:
            return self.async_abort(reason="no_mobile_apps")
        errors: dict[str, str] = {}
        placeholders = {"error": ""}
        if user_input is not None:
            selected = user_input.get("devices") or []
            if not selected:
                errors["devices"] = "select_one"
            else:
                lines: list[str] = []
                for eid in selected:
                    if app := apps.get(eid):
                        try:
                            url = await manager.async_issue(app)
                        except HomeAssistantError as err:
                            lines.append(f"- ⚠️ **{app.title}:** {err}")
                        else:
                            rel = manager.link_path(url.rsplit("/", 1)[-1])
                            lines.append(f"- ✅ **{app.title}:** [Open install page]({rel}) (notification sent)")
                self._link_summary = "\n".join(lines)
                return await self.async_step_link()

        options = [
            SelectOptionDict(
                value=eid,
                label=f"{app.title} ({'has cert' if eid in manager.data['certs'] else 'no cert'})",
            )
            for eid, app in apps.items()
        ]
        return self.async_show_form(
            step_id="issue_app",
            data_schema=vol.Schema(
                {
                    vol.Required("devices", default=[]): SelectSelector(
                        SelectSelectorConfig(options=options, multiple=True, mode=SelectSelectorMode.LIST)
                    )
                }
            ),
            errors=errors,
            description_placeholders=placeholders,
        )

    async def async_step_revoke(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        manager = self._manager()
        if not manager:
            return self.async_abort(reason="not_loaded")
        apps = manager.mobile_entries()
        standalone = manager.standalone_certs()
        options: list[SelectOptionDict] = []
        for eid, app in apps.items():
            status = "has cert" if eid in manager.data["certs"] else "no cert"
            options.append(SelectOptionDict(value=eid, label=f"{app.title} [App — {status}]"))
        for key, cert in standalone.items():
            options.append(SelectOptionDict(value=key, label=f"{cert['title']} [Browser / Device]"))
        if not options:
            return self.async_abort(reason="no_devices")

        errors: dict[str, str] = {}
        placeholders = {"error": ""}
        if user_input is not None:
            key = user_input["device"]
            remove_device = user_input.get("remove_device", False)
            try:
                if remove_device or key.startswith(STANDALONE_PREFIX):
                    await manager.async_remove_device(key)
                else:
                    await manager.async_revoke(key)
            except HomeAssistantError as err:
                errors["base"] = "action_failed"
                placeholders["error"] = str(err)
            else:
                return self.async_create_entry(title="", data={})

        return self.async_show_form(
            step_id="revoke",
            data_schema=vol.Schema(
                {
                    vol.Required("device"): SelectSelector(SelectSelectorConfig(options=options)),
                    vol.Optional("remove_device", default=False): BooleanSelector(),
                }
            ),
            errors=errors,
            description_placeholders=placeholders,
        )

    async def async_step_adopt(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        manager = self._manager()
        if not manager:
            return self.async_abort(reason="not_loaded")
        apps = manager.mobile_entries()
        if not apps:
            return self.async_abort(reason="no_mobile_apps")
        errors: dict[str, str] = {}
        placeholders = {"error": ""}
        if user_input is not None:
            app = apps.get(user_input["device"])
            if not app:
                errors["device"] = "select_one"
            else:
                try:
                    await manager.async_adopt(app, user_input["certificate_id"].strip())
                except HomeAssistantError as err:
                    errors["base"] = "action_failed"
                    placeholders["error"] = str(err)
                else:
                    return self.async_create_entry(title="", data={})

        options = [SelectOptionDict(value=eid, label=app.title) for eid, app in apps.items()]
        return self.async_show_form(
            step_id="adopt",
            data_schema=vol.Schema(
                {
                    vol.Required("device"): SelectSelector(SelectSelectorConfig(options=options)),
                    vol.Required("certificate_id"): str,
                }
            ),
            errors=errors,
            description_placeholders=placeholders,
        )

    async def async_step_status(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if user_input is not None:
            return self.async_create_entry(title="", data={})
        manager = self._manager()
        if not manager:
            return self.async_abort(reason="not_loaded")
        host = self.config_entry.data.get(CONF_HOSTNAME, "")
        zone_id = self.config_entry.data[CONF_ZONE_ID]
        lines: list[str] = []
        if host:
            try:
                hosts = await manager.api.mtls_hostnames(zone_id)
                if host in hosts:
                    lines.append(f"✅ Cloudflare requires client certificates on `{host}`.")
                else:
                    lines.append(f"⚠️ Cloudflare is **not** requiring client certificates on `{host}`.")
            except CloudflareError as err:
                lines.append(f"⚠️ Could not check mTLS hostnames: {err}")
            lines.append(await async_probe_host(self.hass, host))
            lines.extend(check_ha_network(self.hass, host))

        lines.append("")
        certs = manager.data["certs"]
        if certs:
            lines.append(f"**Managed certificates ({len(certs)}):**")
            for key, cert in certs.items():
                kind = "Browser/Device" if key.startswith(STANDALONE_PREFIX) else "App"
                pending = manager.pending_links_for(key)
                suffix = ""
                if pending:
                    rel = manager.link_path(pending[0][0])
                    suffix = f" — [pending link]({rel})"
                lines.append(f"- **{cert['title']}** ({kind}): `{cert['cf_id']}`{suffix}")
        else:
            lines.append("No active certificates issued yet.")

        return self.async_show_form(
            step_id="status",
            data_schema=vol.Schema({}),
            description_placeholders={"report": "\n".join(lines)},
        )

    async def async_step_link(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if user_input is not None:
            return self.async_create_entry(title="", data={})
        return self.async_show_form(
            step_id="link",
            data_schema=vol.Schema({}),
            description_placeholders={"summary": self._link_summary},
        )
