"""Cloudflare mTLS: a client certificate for every Home Assistant app install."""

from __future__ import annotations

import asyncio
import base64
from datetime import timedelta
import html
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
import logging
import secrets
import time
from typing import Any

import aiohttp
from aiohttp import web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
import voluptuous as vol

from homeassistant.config_entries import (
    SIGNAL_CONFIG_ENTRY_CHANGED,
    ConfigEntry,
    ConfigEntryChange,
)
from homeassistant.const import Platform
from homeassistant.core import (
    HomeAssistant,
    ServiceCall,
    ServiceResponse,
    SupportsResponse,
    callback,
)
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import config_validation as cv, device_registry as dr, issue_registry as ir
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.dispatcher import async_dispatcher_connect, async_dispatcher_send
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.http import KEY_HASS, HomeAssistantView
from homeassistant.helpers.network import NoURLAvailableError, get_url
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util, slugify
from homeassistant.util.network import is_local

from .cloudflare import CloudflareApi, CloudflareError, restricted_token_url
from .const import (
    CERT_DAYS,
    CONF_ACCOUNT_ID,
    CONF_API_TOKEN,
    CONF_HOSTNAME,
    CONF_ZONE_ID,
    CONF_ZONE_NAME,
    DOMAIN,
    DOWNLOAD_GRACE,
    ENROLL_PATH,
    ISSUE_BROAD_TOKEN,
    ISSUE_MTLS_OFF,
    LINK_TTL,
    NOTIFY_WAIT,
    PENDING_SETUP_KEY,
    SIGNAL_CERTS_UPDATED,
    STANDALONE_PREFIX,
)

_LOGGER = logging.getLogger(__name__)

PLATFORMS = [Platform.SENSOR, Platform.BUTTON]
# Tailscale / WireGuard CGNAT space (RFC 6598, not publicly routable)
CGNAT_NET = ip_network("100.64.0.0/10")


def _is_private_client(remote: str | None, headers: Any) -> bool:
    """True for LAN/loopback/VPN (including Tailscale 100.64.0.0/10), never Cloudflare."""
    if any(h in headers for h in ("CF-Connecting-IP", "CF-Ray")):
        return False
    try:
        ip = ip_address(remote or "")
    except ValueError:
        return False
    if isinstance(ip, IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return is_local(ip) or (isinstance(ip, IPv4Address) and ip in CGNAT_NET)

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)

ISSUE_SCHEMA = vol.Schema(
    {
        vol.Optional("device_id"): cv.string,
        vol.Optional("name"): cv.string,
    }
)
DEVICE_SCHEMA = vol.Schema({vol.Required("device_id"): cv.string})
ADOPT_SCHEMA = DEVICE_SCHEMA.extend({vol.Required("certificate_id"): cv.string})


def _make_csr(common_name: str) -> tuple[ec.EllipticCurvePrivateKey, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(key, hashes.SHA256())
    )
    return key, csr.public_bytes(serialization.Encoding.PEM).decode()


def _make_p12(key: ec.EllipticCurvePrivateKey, cert_pem: str, name: str, password: str) -> bytes:
    # SHA1/3DES is the PKCS#12 encoding Android, iOS, macOS, Windows, and Linux browsers accept
    encryption = (
        serialization.PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(2048)
        .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
        .hmac_hash(hashes.SHA1())
        .build(password.encode())
    )
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    return pkcs12.serialize_key_and_certificates(name.encode(), key, cert, None, encryption)


async def async_probe_host(hass: HomeAssistant, host: str) -> str:
    """Request the hostname without a certificate: Cloudflare should block it."""
    session = async_get_clientsession(hass)
    try:
        async with session.get(
            f"https://{host}/manifest.json", allow_redirects=False, timeout=aiohttp.ClientTimeout(total=15)
        ) as resp:
            status, cloudflare = resp.status, "cf-ray" in resp.headers
    except (aiohttp.ClientError, TimeoutError) as err:
        return f"⚠️ {host} can't be reached yet ({type(err).__name__}). Check its DNS record and tunnel route."
    if status == 403 and cloudflare:
        return "✅ A request without a certificate is blocked by Cloudflare."
    if not cloudflare:
        return f"⚠️ {host} doesn't seem to be served through Cloudflare (HTTP {status})."
    return (
        f"⚠️ A request without a certificate got HTTP {status}, so it isn't blocked. Add the WAF rule from the "
        "documentation. (A brand-new certificate or rule can take a few minutes to apply.)"
    )


def check_ha_network(hass: HomeAssistant, host: str) -> list[str]:
    """Check Home Assistant's reverse-proxy and external URL settings."""
    notes: list[str] = []
    http = getattr(hass, "http", None)
    proxies = getattr(http, "trusted_proxies", None)
    if proxies is not None and not proxies:
        notes.append(
            "⚠️ Home Assistant has no trusted proxies configured. Enable **Trust X-Forwarded-For** and add your "
            "proxy/tunnel IP under Settings → System → Network (or `http.trusted_proxies`)."
        )
    expected = f"https://{host}"
    external = (hass.config.external_url or "").rstrip("/")
    if not external:
        notes.append(
            f"ℹ️ Home Assistant's External URL isn't set yet. Set it to `{expected}` under Settings → System → Network "
            "and in the companion app."
        )
    elif external.lower() != expected.lower():
        notes.append(
            f"ℹ️ Home Assistant's External URL is `{external}` (expected `{expected}`)."
        )
    else:
        notes.append(f"✅ Home Assistant's External URL is set to `{expected}`.")
    return notes


class CertManager:
    """Keeps one client certificate per mobile_app entry (and standalone devices) in step with Cloudflare."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        self.hass = hass
        self.entry = entry
        self.api = CloudflareApi(async_get_clientsession(hass), entry.data[CONF_API_TOKEN])
        self.zone_id = entry.data[CONF_ZONE_ID]
        self._store: Store[dict[str, Any]] = Store(hass, 1, DOMAIN)
        # known: mobile_app entry ids seen; certs: key -> cert; links: token -> pending download
        self.data: dict[str, Any] = {"known": None, "certs": {}, "links": {}}
        self._lock = asyncio.Lock()

    async def async_load(self) -> None:
        if stored := await self._store.async_load():
            self.data = stored
            self.data.setdefault("certs", {})
            self.data.setdefault("links", {})

    async def _save(self) -> None:
        await self._store.async_save(self.data)

    def _notify_updated(self) -> None:
        async_dispatcher_send(self.hass, SIGNAL_CERTS_UPDATED)

    def mobile_entries(self) -> dict[str, ConfigEntry]:
        return {e.entry_id: e for e in self.hass.config_entries.async_entries("mobile_app")}

    def standalone_certs(self) -> dict[str, dict[str, Any]]:
        return {k: v for k, v in self.data["certs"].items() if k.startswith(STANDALONE_PREFIX)}

    def _local_base_url(self) -> str:
        try:
            return get_url(self.hass, allow_external=False, allow_cloud=False, prefer_external=False)
        except NoURLAvailableError as err:
            raise HomeAssistantError(
                "Home Assistant has no local URL configured. Set an Internal URL under Settings → System → Network."
            ) from err

    def link_path(self, token: str) -> str:
        return f"{ENROLL_PATH}/{token}"

    def link_url(self, token: str) -> str:
        return f"{self._local_base_url()}{self.link_path(token)}"

    def try_link_url(self, token: str) -> str | None:
        try:
            return self.link_url(token)
        except HomeAssistantError:
            return None

    def pending_links_for(self, key: str) -> list[tuple[str, dict[str, Any]]]:
        return [(t, link) for t, link in self.data["links"].items() if link["entry_id"] == key]

    async def async_seed(self) -> None:
        """On first setup, record the existing app installs without issuing anything."""
        async with self._lock:
            if self.data["known"] is None:
                self.data["known"] = sorted(self.mobile_entries())
                await self._save()
                _LOGGER.info("Recorded %d existing app install(s)", len(self.data["known"]))

    async def async_catch_up(self) -> None:
        async with self._lock:
            current = self.mobile_entries()
            known = set(self.data["known"] or [])
            new = [e for e in current if e not in known]
            gone = [
                e
                for e in self.data["certs"]
                if not e.startswith(STANDALONE_PREFIX) and e not in current
            ]
            self.data["known"] = sorted(current)
            await self._save()
            if gone and not current:
                _LOGGER.warning("No mobile_app entries found; not revoking %d certificate(s)", len(gone))
                gone = []
        for eid in gone:
            try:
                await self.async_revoke(eid)
            except HomeAssistantError as err:  # stays recorded, so the next setup retries
                _LOGGER.error("Revoking the certificate of removed app %s: %s", eid, err)
        for eid in new:
            try:
                await self.async_issue(current[eid])
            except HomeAssistantError as err:
                _LOGGER.error("Issuing a certificate for %s: %s", current[eid].title, err)

    async def async_run_pending_setup(self, pending: dict[str, Any]) -> None:
        """Issue certificates requested during the initial config flow."""
        apps = self.mobile_entries()
        for eid in pending.get("issue_devices") or []:
            if entry := apps.get(eid):
                try:
                    await self.async_issue(entry)
                except HomeAssistantError as err:
                    _LOGGER.error("Issuing initial certificate for %s: %s", entry.title, err)
        if this_name := pending.get("this_device_name"):
            try:
                _key, url, password = await self.async_issue_standalone(this_name)
                await self._async_persistent_link(this_name, url, password)
            except HomeAssistantError as err:
                _LOGGER.error("Issuing initial certificate for %s: %s", this_name, err)

    @callback
    def async_entry_changed(self, change: ConfigEntryChange, entry: ConfigEntry) -> None:
        if entry.domain != "mobile_app":
            return
        if change == ConfigEntryChange.ADDED:
            self.hass.async_create_task(self._async_added(entry))
        elif change == ConfigEntryChange.REMOVED:
            self.hass.async_create_task(self._async_removed(entry.entry_id))

    async def _async_added(self, entry: ConfigEntry) -> None:
        async with self._lock:
            known = self.data["known"] or []
            if entry.entry_id in known:
                return
            known.append(entry.entry_id)
            self.data["known"] = known
            await self._save()
        self._notify_updated()
        try:
            await self.async_issue(entry)
        except HomeAssistantError as err:
            _LOGGER.error("Issuing a certificate for %s: %s", entry.title, err)

    async def _async_removed(self, entry_id: str) -> None:
        async with self._lock:
            if self.data["known"] and entry_id in self.data["known"]:
                self.data["known"].remove(entry_id)
                await self._save()
        try:
            await self.async_revoke(entry_id)
        except HomeAssistantError as err:
            _LOGGER.error("Revoking the certificate of removed app %s: %s", entry_id, err)
        self._notify_updated()

    async def _async_mint(
        self, key: str, title: str, kind: str
    ) -> tuple[str, str, str | None]:
        """Mint a new certificate + .p12 and store a pending link; return (token, password, stale_prev_id)."""
        # Fail before calling Cloudflare if HA has no local URL
        self._local_base_url()
        stale_prev_id: str | None = None
        async with self._lock:
            suffix = key[-8:]
            key_obj, csr = await self.hass.async_add_executor_job(_make_csr, f"hass {title[:32]} {suffix}")
            res = await self.api.create_cert(self.zone_id, csr, CERT_DAYS)
            password = "-".join(secrets.token_hex(2) for _ in range(4))
            p12 = await self.hass.async_add_executor_job(
                _make_p12, key_obj, res["certificate"], f"Home Assistant ({title})", password
            )
            old = self.data["certs"].get(key)
            cert_record: dict[str, Any] = {
                "cf_id": res["id"],
                "title": title,
                "issued": int(time.time()),
                "kind": kind,
            }
            if old:
                # Defer revoking the active cert until the new .p12 is downloaded
                cert_record["previous_cf_id"] = old["cf_id"]
                stale_prev_id = old.get("previous_cf_id")
            self.data["certs"][key] = cert_record
            self._drop_links(key)
            token = secrets.token_urlsafe(24)
            self.data["links"][token] = {
                "entry_id": key,
                "title": title,
                "password": password,
                "p12": base64.b64encode(p12).decode(),
                "expires": int(time.time()) + LINK_TTL,
            }
            await self._save()
        _LOGGER.info("Issued client certificate %s for %s", res["id"], title)
        if stale_prev_id:
            try:
                await self.api.revoke_cert(self.zone_id, stale_prev_id)
            except HomeAssistantError as err:
                _LOGGER.warning("Could not revoke superseded certificate %s: %s", stale_prev_id, err)
        self._notify_updated()
        return token, password, stale_prev_id

    async def async_issue(self, entry: ConfigEntry) -> str:
        """Issue a certificate for the app install, deferring revocation of the old one until download."""
        token, _password, _ = await self._async_mint(entry.entry_id, entry.title, "mobile_app")
        self.hass.async_create_background_task(
            self._async_notify(entry, token), f"{DOMAIN} notify {entry.title}"
        )
        return self.link_url(token)

    async def async_issue_standalone(
        self, name: str, existing_key: str | None = None
    ) -> tuple[str, str, str]:
        """Issue (or rotate) a certificate for a browser, laptop, or other non-app device."""
        clean_name = name.strip()
        if not clean_name:
            raise ServiceValidationError("Provide a device name")
        key = existing_key or f"{STANDALONE_PREFIX}{secrets.token_hex(4)}"
        token, password, _ = await self._async_mint(key, clean_name, "standalone")
        return key, self.link_url(token), password

    async def async_mark_downloaded(self, token: str) -> None:
        """Record a download and revoke any replaced previous certificate."""
        prev_id: str | None = None
        title: str | None = None
        async with self._lock:
            link = self.data["links"].get(token)
            if not link:
                return
            title = link.get("title")
            link.setdefault("downloaded", int(time.time()))
            cert = self.data["certs"].get(link["entry_id"])
            if cert and (prev_id := cert.pop("previous_cf_id", None)):
                pass
            await self._save()
        if title:
            await self._async_dismiss_persistent_link(title)
        if prev_id:
            try:
                await self.api.revoke_cert(self.zone_id, prev_id)
                _LOGGER.info("Revoked replaced client certificate %s after download", prev_id)
            except HomeAssistantError as err:
                _LOGGER.error("Revoke the replaced certificate %s in Cloudflare: %s", prev_id, err)
        self._notify_updated()

    async def async_revoke(self, key: str) -> bool:
        async with self._lock:
            if not (cert := self.data["certs"].get(key)):
                return False
            cf_id = cert["cf_id"]
            prev_id = cert.get("previous_cf_id")
            await self.api.revoke_cert(self.zone_id, cf_id)
            if prev_id:
                try:
                    await self.api.revoke_cert(self.zone_id, prev_id)
                except HomeAssistantError as err:
                    _LOGGER.warning("Could not revoke previous certificate %s: %s", prev_id, err)
            del self.data["certs"][key]
            self._drop_links(key)
            await self._save()
        await self._async_dismiss_persistent_link(cert["title"])
        if key.startswith(STANDALONE_PREFIX):
            dev_reg = dr.async_get(self.hass)
            if device := dev_reg.async_get_device(identifiers={(DOMAIN, key)}):
                dev_reg.async_remove_device(device.id)
        _LOGGER.info("Revoked client certificate %s of %s", cf_id, cert["title"])
        self._notify_updated()
        return True

    async def async_remove_device(self, key: str) -> bool:
        """Revoke the certificate and remove the device from Home Assistant."""
        revoked = await self.async_revoke(key)
        if not key.startswith(STANDALONE_PREFIX):
            if self.hass.config_entries.async_get_entry(key):
                await self.hass.config_entries.async_remove(key)
                return True
        return revoked

    async def async_adopt(self, entry: ConfigEntry, cert_id: str) -> None:
        """Record a certificate made elsewhere (e.g. in the dashboard) as this device's."""
        cert = await self.api.get_cert(self.zone_id, cert_id)
        if cert["status"] != "active":
            raise ServiceValidationError(f"Certificate {cert_id} is {cert['status']}")
        async with self._lock:
            self.data["certs"][entry.entry_id] = {
                "cf_id": cert_id,
                "title": entry.title,
                "issued": int(time.time()),
                "kind": "mobile_app",
            }
            await self._save()
        self._notify_updated()

    async def _async_persistent_link(
        self, title: str, url: str, password: str | None = None, *, pushed_to_phone: bool = False
    ) -> None:
        token = url.rsplit("/", 1)[-1]
        rel = self.link_path(token)
        pw_line = f"\n\nPassword: `{password}`" if password else ""
        if pushed_to_phone:
            notif_title = f"Certificate sent to {title}"
            msg = (
                f"Sent to **{title}** — download on LAN or Tailscale within 24 hours, "
                f"or [open the install page]({rel}) directly.{pw_line}"
            )
        else:
            notif_title = f"mTLS certificate ready for {title}"
            msg = (
                f"Open on LAN or Tailscale within 24 hours to install the certificate:\n\n"
                f"[Open install page]({rel}){pw_line}"
            )
        try:
            await self.hass.services.async_call(
                "persistent_notification",
                "create",
                {
                    "title": notif_title,
                    "message": msg,
                    "notification_id": f"{DOMAIN}_{slugify(title)}",
                },
                blocking=False,
            )
        except Exception as err:  # noqa: BLE001
            _LOGGER.warning("Could not create persistent notification for %s: %s", title, err)

    async def _async_dismiss_persistent_link(self, title: str) -> None:
        try:
            await self.hass.services.async_call(
                "persistent_notification",
                "dismiss",
                {"notification_id": f"{DOMAIN}_{slugify(title)}"},
                blocking=False,
            )
        except Exception:  # noqa: BLE001
            pass

    async def _async_notify(self, entry: ConfigEntry, token: str) -> None:
        # mobile_app registers notify.mobile_app_<device name> once the app has sent its push token
        device_name = entry.data.get("device_name") or entry.title
        service = slugify(f"mobile_app_{device_name}")
        deadline = time.monotonic() + NOTIFY_WAIT
        while not self.hass.services.has_service("notify", service):
            if time.monotonic() > deadline or entry.entry_id not in self.mobile_entries():
                _LOGGER.warning(
                    "%s has no push registration; posting a persistent notification with the link",
                    entry.title,
                )
                if url := self.try_link_url(token):
                    await self._async_persistent_link(entry.title, url)
                return
            await asyncio.sleep(10)
        url = self.try_link_url(token)
        if not url:
            _LOGGER.error("Cannot send certificate link to %s: no local URL configured", entry.title)
            return
        try:
            await self.hass.services.async_call(
                "notify",
                service,
                {
                    "title": "Remote access certificate",
                    "message": "Only works on home Wi-Fi. Expires in 24 hours.",
                    "data": {
                        "clickAction": url,
                        "url": url,
                        "tag": DOMAIN,
                        "actions": [{"action": "URI", "title": "Install", "uri": url}],
                    },
                },
                blocking=True,
            )
        except Exception as err:  # noqa: BLE001
            _LOGGER.warning("Push notification to %s failed (%s); posting persistent notification", entry.title, err)
            await self._async_persistent_link(entry.title, url)
            return
        _LOGGER.info("Sent the certificate link to %s", entry.title)

    def _drop_links(self, entry_id: str) -> None:
        for token in [t for t, link in self.data["links"].items() if link["entry_id"] == entry_id]:
            del self.data["links"][token]

    async def async_expire_links(self, _now: Any = None) -> None:
        changed = False
        async with self._lock:
            now = time.time()
            stale = [
                t
                for t, link in self.data["links"].items()
                if link["expires"] < now or link.get("downloaded", now) + DOWNLOAD_GRACE < now
            ]
            for token in stale:
                del self.data["links"][token]
            if stale:
                await self._save()
                changed = True
        if changed:
            self._notify_updated()


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Remote access certificate</title>
<style>
:root{{--bg:#f6f7f9;--fg:#1c1f24;--muted:#5d6470;--card:#fff;--accent:#0b72c7;--line:#dde1e6}}
@media (prefers-color-scheme:dark){{:root{{--bg:#15171a;--fg:#e8eaed;--muted:#9aa1ab;--card:#1f2226;--accent:#4aa3f0;--line:#33373d}}}}
body{{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,sans-serif}}
main{{max-width:34rem;margin:0 auto;padding:24px 16px}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px;margin:16px 0}}
.pw-row{{display:flex;align-items:center;gap:12px;margin:8px 0 14px}}
code{{flex:1;display:block;font:600 1.4rem/1.3 ui-monospace,monospace;letter-spacing:.04em;user-select:all;word-break:break-all}}
button.copy{{background:transparent;color:var(--accent);border:1px solid var(--accent);border-radius:8px;padding:8px 14px;font:600 .95rem system-ui,sans-serif;cursor:pointer;white-space:nowrap}}
a.btn{{display:block;text-align:center;background:var(--accent);color:#fff;text-decoration:none;font-weight:600;padding:14px;border-radius:10px}}
ol{{padding-left:1.2rem}} li{{margin:6px 0}} small{{color:var(--muted)}}
</style></head><body><main>
<h1>Remote access for {title}</h1>
<div class="card"><small>Certificate password</small>
<div class="pw-row"><code id="pw">{password}</code><button type="button" class="copy" id="copy-btn">Copy</button></div>
<a class="btn" href="{token}/hass.p12" download="hass.p12">Download certificate</a></div>
<div class="card"><strong>Android</strong><ol>
<li>Tap <b>Copy</b> above, then tap <b>Download certificate</b>.</li>
<li>Open the downloaded <b>hass.p12</b>. If the phone says it can't be installed from there, go to
Settings &gt; Security &amp; privacy &gt; More security settings &gt; Encryption &amp; credentials &gt;
Install a certificate &gt; <b>VPN &amp; app user certificate</b> and pick the file.</li>
<li>Paste the password and keep the suggested name.</li>
<li>When the Home Assistant app asks you to choose a certificate, pick this one.</li></ol></div>
<div class="card"><strong>iPhone / iPad</strong><ol>
<li>Tap <b>Copy</b>, download the certificate and save it to Files.</li>
<li>In the Home Assistant app, open the server's settings, choose the client certificate option and import <b>hass.p12</b> with the password.</li></ol></div>
<div class="card"><strong>Laptop / Desktop browser</strong><ol>
<li>Tap <b>Copy</b> and download <b>hass.p12</b>.</li>
<li><b>macOS / Windows (Chrome / Edge / Safari):</b> double-click <b>hass.p12</b> to import it into your system keychain / Personal certificate store using the password.</li>
<li><b>Firefox:</b> open Settings &gt; Privacy &amp; Security &gt; Certificates &gt; <b>Manage Certificates</b> &gt; <b>Your Certificates</b> &gt; Import, select <b>hass.p12</b> and paste the password. If Firefox doesn't prompt for the certificate, temporarily set <code>network.http.http3.enable</code> to <code>false</code> in <code>about:config</code>, reload to pick the certificate, then you can re-enable it.</li>
<li><b>Linux Chrome / Chromium:</b> open Settings &gt; Privacy and security &gt; Security &gt; Manage certificates &gt; Your certificates &gt; Import.</li>
<li>Fully quit and reopen the browser, then open your Home Assistant URL and pick this certificate when prompted.</li></ol></div>
<p><small>This link only works on your local network or VPN (not through Cloudflare). It stops working 10 minutes after the download, or at the latest {expires}.</small></p>
<script>
document.getElementById('copy-btn').addEventListener('click', function() {{
  var pw = document.getElementById('pw').textContent;
  var btn = this;
  function done() {{ btn.textContent = 'Copied!'; setTimeout(function() {{ btn.textContent = 'Copy'; }}, 2000); }}
  if (navigator.clipboard && window.isSecureContext) {{
    navigator.clipboard.writeText(pw).then(done);
  }} else {{
    var ta = document.createElement('textarea');
    ta.value = pw; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try {{ document.execCommand('copy'); done(); }} finally {{ document.body.removeChild(ta); }}
  }}
}});
</script>
</main></body></html>"""


class EnrollView(HomeAssistantView):
    """One-time certificate download page, for local client addresses only."""

    url = ENROLL_PATH + "/{token}"
    extra_urls = [ENROLL_PATH + "/{token}/hass.p12"]
    name = "api:cloudflare_mtls:enroll"
    requires_auth = False

    async def get(self, request: web.Request, token: str) -> web.Response:
        hass = request.app[KEY_HASS]
        headers = {
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
        }
        if not _is_private_client(request.remote, request.headers):
            return web.Response(
                status=403,
                text="Forbidden: open this link on your local network or VPN (not through Cloudflare).\n",
                headers=headers,
            )
        manager: CertManager | None = hass.data.get(DOMAIN)
        if manager:
            await manager.async_expire_links()
        link = manager.data["links"].get(token) if manager else None
        if not link:
            return web.Response(status=404, text="This link has expired or was already used.\n", headers=headers)
        if request.path.endswith("/hass.p12"):
            p12_bytes = base64.b64decode(link["p12"])
            await manager.async_mark_downloaded(token)
            headers["Content-Disposition"] = 'attachment; filename="hass.p12"'
            return web.Response(body=p12_bytes, content_type="application/x-pkcs12", headers=headers)
        expires_dt = dt_util.as_local(dt_util.utc_from_timestamp(link["expires"]))
        page = PAGE.format(
            title=html.escape(link["title"]),
            password=html.escape(link["password"]),
            token=html.escape(token),
            expires=expires_dt.strftime("%a %d %b %H:%M"),
        )
        return web.Response(text=page, content_type="text/html", headers=headers)


def _resolve_device(hass: HomeAssistant, device_id: str) -> tuple[str, ConfigEntry | None]:
    """Return (cert_key, mobile_app_entry_or_None) for a mobile_app or standalone cloudflare_mtls device."""
    device = dr.async_get(hass).async_get(device_id)
    if not device:
        raise ServiceValidationError("Unknown device")
    for domain, ident in device.identifiers:
        if domain == DOMAIN and ident.startswith(STANDALONE_PREFIX):
            return ident, None
    for entry_id in device.config_entries:
        entry = hass.config_entries.async_get_entry(entry_id)
        if entry and entry.domain == "mobile_app":
            return entry.entry_id, entry
    raise ServiceValidationError("Pick a device registered by the Home Assistant app or Cloudflare mTLS")


def _entry_for_device(hass: HomeAssistant, device_id: str) -> ConfigEntry:
    _key, entry = _resolve_device(hass, device_id)
    if entry is None:
        raise ServiceValidationError("Pick a device registered by the Home Assistant app")
    return entry


async def async_check_cloudflare(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Raise repair issues for a token broader than needed and a hostname without mTLS."""
    api = CloudflareApi(async_get_clientsession(hass), entry.data[CONF_API_TOKEN])
    zone_id = entry.data[CONF_ZONE_ID]
    try:
        zones = await api.zones()
        if not entry.data.get(CONF_ACCOUNT_ID) and (zone := next((z for z in zones if z["id"] == zone_id), None)):
            # Entries made before 1.1 only stored the zone ID
            hass.config_entries.async_update_entry(
                entry, data={**entry.data, CONF_ACCOUNT_ID: zone["account"]["id"], CONF_ZONE_NAME: zone["name"]}
            )
        caps = await api.capabilities(zone_id, entry.data.get(CONF_ACCOUNT_ID), len(zones))
        host = entry.data.get(CONF_HOSTNAME)
        mtls_hosts = await api.mtls_hostnames(zone_id) if (host and caps.hosts) else None
    except CloudflareError as err:
        _LOGGER.warning("Checking the Cloudflare token: %s", err)
        return
    if caps.broad:
        ir.async_create_issue(
            hass,
            DOMAIN,
            ISSUE_BROAD_TOKEN,
            is_fixable=True,
            severity=ir.IssueSeverity.WARNING,
            translation_key=ISSUE_BROAD_TOKEN,
            translation_placeholders={
                "extras": ", ".join(caps.extras),
                "url": restricted_token_url(entry.data.get(CONF_ACCOUNT_ID), zone_id),
            },
            data={"entry_id": entry.entry_id, "extras": ", ".join(caps.extras)},
        )
    else:
        ir.async_delete_issue(hass, DOMAIN, ISSUE_BROAD_TOKEN)

    if host and mtls_hosts is not None and host not in mtls_hosts:
        ir.async_create_issue(
            hass,
            DOMAIN,
            ISSUE_MTLS_OFF,
            is_fixable=True,
            severity=ir.IssueSeverity.ERROR,
            translation_key=ISSUE_MTLS_OFF,
            translation_placeholders={"host": host},
            data={"entry_id": entry.entry_id},
        )
    else:
        ir.async_delete_issue(hass, DOMAIN, ISSUE_MTLS_OFF)


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    manager = CertManager(hass, entry)
    await manager.async_load()
    await manager.async_seed()
    hass.data[DOMAIN] = manager
    entry.async_on_unload(async_dispatcher_connect(hass, SIGNAL_CONFIG_ENTRY_CHANGED, manager.async_entry_changed))
    entry.async_on_unload(async_track_time_interval(hass, manager.async_expire_links, timedelta(hours=1)))
    entry.async_create_background_task(hass, manager.async_catch_up(), f"{DOMAIN} catch up")
    entry.async_create_background_task(hass, async_check_cloudflare(hass, entry), f"{DOMAIN} check token")
    if pending := hass.data.pop(PENDING_SETUP_KEY, None):
        entry.async_create_background_task(hass, manager.async_run_pending_setup(pending), f"{DOMAIN} initial issue")

    if not hass.data.get(f"{DOMAIN}_view"):  # views can't be unregistered; it answers 404 while unloaded
        hass.http.register_view(EnrollView())
        hass.data[f"{DOMAIN}_view"] = True

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    async def issue(call: ServiceCall) -> ServiceResponse:
        device_id = call.data.get("device_id")
        name = call.data.get("name")
        if not device_id and not name:
            raise ServiceValidationError("Provide either device_id or name")
        if device_id:
            key, mobile_entry = _resolve_device(hass, device_id)
            if mobile_entry is not None:
                return {"url": await manager.async_issue(mobile_entry)}
            existing = manager.data["certs"].get(key)
            cert_name = name or (existing["title"] if existing else "Device")
            _k, url, _pw = await manager.async_issue_standalone(cert_name, existing_key=key)
            return {"url": url}
        _k, url, _pw = await manager.async_issue_standalone(name)
        return {"url": url}

    async def revoke(call: ServiceCall) -> ServiceResponse:
        key, _entry = _resolve_device(hass, call.data["device_id"])
        return {"revoked": await manager.async_revoke(key)}

    async def adopt(call: ServiceCall) -> None:
        await manager.async_adopt(_entry_for_device(hass, call.data["device_id"]), call.data["certificate_id"])

    async def list_certs(call: ServiceCall) -> ServiceResponse:
        apps = manager.mobile_entries()
        devices: list[dict[str, Any]] = [
            {
                "name": app.title,
                "kind": "mobile_app",
                "certificate_id": manager.data["certs"].get(eid, {}).get("cf_id"),
                "links": [
                    url
                    for t, link in manager.data["links"].items()
                    if link["entry_id"] == eid and (url := manager.try_link_url(t))
                ],
            }
            for eid, app in apps.items()
        ]
        for key, cert in manager.standalone_certs().items():
            devices.append(
                {
                    "name": cert["title"],
                    "kind": "standalone",
                    "certificate_id": cert.get("cf_id"),
                    "links": [
                        url
                        for t, link in manager.data["links"].items()
                        if link["entry_id"] == key and (url := manager.try_link_url(t))
                    ],
                }
            )
        return {"devices": devices}

    hass.services.async_register(DOMAIN, "issue", issue, ISSUE_SCHEMA, SupportsResponse.OPTIONAL)
    hass.services.async_register(DOMAIN, "revoke", revoke, DEVICE_SCHEMA, SupportsResponse.OPTIONAL)
    hass.services.async_register(DOMAIN, "adopt", adopt, ADOPT_SCHEMA)
    hass.services.async_register(DOMAIN, "list", list_certs, supports_response=SupportsResponse.ONLY)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    unloaded = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    for service in ("issue", "revoke", "adopt", "list"):
        hass.services.async_remove(DOMAIN, service)
    hass.data.pop(DOMAIN, None)
    return unloaded


async def async_remove_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    ir.async_delete_issue(hass, DOMAIN, ISSUE_BROAD_TOKEN)
    ir.async_delete_issue(hass, DOMAIN, ISSUE_MTLS_OFF)
