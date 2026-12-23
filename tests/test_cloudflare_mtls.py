"""Unit tests for Cloudflare mTLS (runs with stdlib unittest + cryptography)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import AsyncMock, MagicMock

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def _install_stubs() -> None:
    """Install minimal stubs for homeassistant, aiohttp, and voluptuous if not installed."""
    if "aiohttp" not in sys.modules:
        aiohttp = types.ModuleType("aiohttp")

        class ClientError(Exception):
            pass

        class ClientTimeout:
            def __init__(self, total: float | None = None) -> None:
                self.total = total

        class ClientSession:
            pass

        aiohttp.ClientError = ClientError
        aiohttp.ClientTimeout = ClientTimeout
        aiohttp.ClientSession = ClientSession
        web = types.ModuleType("aiohttp.web")

        class Request:
            pass

        class Response:
            def __init__(self, **kwargs):
                self.kwargs = kwargs

        web.Request = Request
        web.Response = Response
        aiohttp.web = web
        sys.modules["aiohttp"] = aiohttp
        sys.modules["aiohttp.web"] = web

    if "voluptuous" not in sys.modules:
        vol = types.ModuleType("voluptuous")

        class Schema:
            def __init__(self, schema):
                self.schema = schema

            def extend(self, extra):
                return Schema({**self.schema, **extra})

        vol.Schema = Schema
        vol.Required = lambda key, **kw: key
        vol.Optional = lambda key, **kw: key
        sys.modules["voluptuous"] = vol

    if "homeassistant" not in sys.modules:
        def _mod(name: str) -> types.ModuleType:
            m = types.ModuleType(name)
            sys.modules[name] = m
            return m

        ha = _mod("homeassistant")
        exc = _mod("homeassistant.exceptions")

        class HomeAssistantError(Exception):
            pass

        class ServiceValidationError(HomeAssistantError):
            pass

        exc.HomeAssistantError = HomeAssistantError
        exc.ServiceValidationError = ServiceValidationError

        const = _mod("homeassistant.const")

        class Platform:
            SENSOR = "sensor"
            BUTTON = "button"

        class EntityCategory:
            DIAGNOSTIC = "diagnostic"
            CONFIG = "config"

        const.Platform = Platform
        const.EntityCategory = EntityCategory

        ce = _mod("homeassistant.config_entries")
        ce.SIGNAL_CONFIG_ENTRY_CHANGED = "config_entry_changed"

        class ConfigEntry:
            def __init__(self, entry_id="e1", title="Phone", domain="mobile_app", data=None):
                self.entry_id = entry_id
                self.title = title
                self.domain = domain
                self.data = data or {}

        class ConfigEntryChange:
            ADDED = "added"
            REMOVED = "removed"

        class ConfigFlow:
            def __init_subclass__(cls, **kwargs):
                pass

        class OptionsFlow:
            pass

        ce.ConfigEntry = ConfigEntry
        ce.ConfigEntryChange = ConfigEntryChange
        ce.ConfigFlow = ConfigFlow
        ce.ConfigFlowResult = dict
        ce.OptionsFlow = OptionsFlow

        core = _mod("homeassistant.core")
        core.HomeAssistant = object
        core.ServiceCall = object
        core.ServiceResponse = dict
        core.SupportsResponse = types.SimpleNamespace(OPTIONAL="optional", ONLY="only")
        core.callback = lambda fn: fn

        helpers = _mod("homeassistant.helpers")
        cv = _mod("homeassistant.helpers.config_validation")
        cv.config_entry_only_config_schema = lambda domain: {}
        cv.string = str
        helpers.config_validation = cv

        dr = _mod("homeassistant.helpers.device_registry")
        dr.async_get = lambda hass: hass.device_registry
        dr.async_entries_for_config_entry = lambda reg, eid: []
        dr.DeviceEntryType = types.SimpleNamespace(SERVICE="service")
        dr.DeviceInfo = dict
        helpers.device_registry = dr

        er = _mod("homeassistant.helpers.entity_registry")
        er.async_get = lambda hass: hass.entity_registry
        helpers.entity_registry = er

        ir = _mod("homeassistant.helpers.issue_registry")
        ir.async_create_issue = MagicMock()
        ir.async_delete_issue = MagicMock()
        ir.IssueSeverity = types.SimpleNamespace(WARNING="warning", ERROR="error")
        helpers.issue_registry = ir

        ac = _mod("homeassistant.helpers.aiohttp_client")
        ac.async_get_clientsession = lambda hass: hass.session

        disp = _mod("homeassistant.helpers.dispatcher")
        disp.async_dispatcher_connect = lambda *a, **kw: (lambda: None)
        disp.async_dispatcher_send = MagicMock()

        ev = _mod("homeassistant.helpers.event")
        ev.async_track_time_interval = lambda *a, **kw: (lambda: None)

        http = _mod("homeassistant.helpers.http")
        http.KEY_HASS = "hass"

        class HomeAssistantView:
            pass

        http.HomeAssistantView = HomeAssistantView

        net = _mod("homeassistant.helpers.network")

        class NoURLAvailableError(Exception):
            pass

        net.NoURLAvailableError = NoURLAvailableError
        net.get_url = lambda hass, **kw: hass._internal_url()

        storage = _mod("homeassistant.helpers.storage")

        class Store:
            def __init__(self, hass, version, key):
                self._data = None

            async def async_load(self):
                return self._data

            async def async_save(self, data):
                self._data = data

        storage.Store = Store

        sel = _mod("homeassistant.helpers.selector")
        for cls_name in (
            "BooleanSelector",
            "SelectOptionDict",
            "SelectSelector",
            "SelectSelectorConfig",
            "SelectSelectorMode",
            "TextSelector",
            "TextSelectorConfig",
            "TextSelectorType",
        ):
            setattr(sel, cls_name, MagicMock())
        sel.TextSelectorType.PASSWORD = "password"
        sel.SelectSelectorMode.LIST = "list"

        util = _mod("homeassistant.util")
        util.slugify = lambda s: s.lower().replace(" ", "_")
        dt_mod = _mod("homeassistant.util.dt")
        dt_mod.utc_from_timestamp = lambda ts: datetime.fromtimestamp(ts, tz=timezone.utc)
        dt_mod.as_local = lambda d: d
        util.dt = dt_mod

        util_net = _mod("homeassistant.util.network")
        util_net.is_local = lambda ip: ip.is_private or ip.is_loopback

        def_mod = _mod("homeassistant.data_entry_flow")
        def_mod.FlowResult = dict

        comp = _mod("homeassistant.components")
        rep = _mod("homeassistant.components.repairs")

        class RepairsFlow:
            pass

        rep.RepairsFlow = RepairsFlow
        comp.repairs = rep


_install_stubs()

from custom_components.cloudflare_mtls import (  # noqa: E402
    EnrollView,
    PAGE,
    CertManager,
    _is_private_client,
    _make_csr,
    _make_p12,
    check_ha_network,
)
from custom_components.cloudflare_mtls.cloudflare import (  # noqa: E402
    CloudflareApi,
    CloudflareError,
    REQUEST_TIMEOUT,
    restricted_token_url,
    setup_token_url,
)
from custom_components.cloudflare_mtls.config_flow import normalize_host  # noqa: E402
from custom_components.cloudflare_mtls.const import (  # noqa: E402
    CONF_API_TOKEN,
    CONF_ZONE_ID,
    STANDALONE_PREFIX,
)
from homeassistant.config_entries import ConfigEntry  # noqa: E402
from homeassistant.exceptions import HomeAssistantError  # noqa: E402
from homeassistant.helpers.network import NoURLAvailableError  # noqa: E402


class _FakeResp:
    def __init__(self, status: int, body: dict):
        self.status = status
        self._body = body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def json(self, content_type=None):
        return self._body


class _FakeHass:
    def __init__(self, internal_url: str | None = "http://192.168.1.10:8123"):
        self._url = internal_url
        self.session = MagicMock()
        self.config = types.SimpleNamespace(external_url=None)
        self.http = types.SimpleNamespace(trusted_proxies=[])
        self.device_registry = MagicMock()
        self.device_registry.async_get_device.return_value = None
        self.config_entries = MagicMock()
        self.config_entries.async_entries.return_value = []
        self.services = MagicMock()
        self.services.has_service.return_value = False
        self.services.async_call = AsyncMock()
        self.tasks = []

    def _internal_url(self):
        if not self._url:
            raise NoURLAvailableError()
        return self._url

    async def async_add_executor_job(self, func, *args):
        return func(*args)

    def async_create_background_task(self, coro, name):
        coro.close()
        self.tasks.append(name)


def _self_signed_pem_from_csr(csr_pem: str) -> str:
    csr = x509.load_pem_x509_csr(csr_pem.encode())
    ca_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")]))
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=3650))
        .sign(ca_key, hashes.SHA256())
    )
    from cryptography.hazmat.primitives import serialization

    return cert.public_bytes(serialization.Encoding.PEM).decode()


class TestFilesAndUrls(unittest.TestCase):
    def test_translations_match_strings(self):
        base = ROOT / "custom_components" / "cloudflare_mtls"
        strings = json.loads((base / "strings.json").read_text())
        en = json.loads((base / "translations" / "en.json").read_text())
        self.assertEqual(strings, en)

    def test_services_yaml_valid(self):
        base = ROOT / "custom_components" / "cloudflare_mtls"
        data = yaml.safe_load((base / "services.yaml").read_text())
        self.assertEqual(set(data.keys()), {"issue", "revoke", "adopt", "list"})
        self.assertIn("name", data["issue"]["fields"])

    def test_token_urls(self):
        setup_url = setup_token_url()
        self.assertIn("argotunnel", setup_url)
        self.assertIn("api_tokens", setup_url)
        self.assertIn("ssl_and_certificates", setup_url)
        self.assertIn("firewall_services", setup_url)
        restricted = restricted_token_url("acc1", "zone1")
        self.assertIn("zoneId=zone1", restricted)
        self.assertIn("accountId=acc1", restricted)

    def test_enroll_page_formats_cleanly(self):
        rendered = PAGE.format(
            title="My Phone",
            password="ab12-cd34-ef56-7890",
            token="tok123",
            expires="Wed 23 Dec 12:00",
        )
        self.assertIn("copy-btn", rendered)
        self.assertIn("Laptop / Desktop browser", rendered)
        self.assertIn("ab12-cd34-ef56-7890", rendered)


class TestHostnameValidation(unittest.TestCase):
    def test_valid_hosts(self):
        self.assertEqual(normalize_host("HASS.Example.COM.", "example.com"), ("hass.example.com", None))
        self.assertEqual(normalize_host("example.com", "example.com"), ("example.com", None))

    def test_rejects_urls_and_injection(self):
        self.assertEqual(normalize_host("https://hass.example.com", "example.com")[1], "invalid_host")
        self.assertEqual(normalize_host("hass.example.com/api", "example.com")[1], "invalid_host")
        self.assertEqual(normalize_host('a" or true or "b.example.com', "example.com")[1], "invalid_host")
        self.assertEqual(normalize_host("hass.other.com", "example.com")[1], "not_in_zone")


class TestCloudflareApi(unittest.IsolatedAsyncioTestCase):
    async def test_zones_pagination_and_timeout(self):
        calls = []

        def fake_request(method, url, **kwargs):
            calls.append((method, url, kwargs))
            page = kwargs["params"]["page"]
            if page == 1:
                return _FakeResp(200, {"success": True, "result": [{"id": "z1"}], "result_info": {"total_pages": 2}})
            return _FakeResp(200, {"success": True, "result": [{"id": "z2"}], "result_info": {"total_pages": 2}})

        session = MagicMock()
        session.request.side_effect = fake_request
        api = CloudflareApi(session, "tok")
        zones = await api.zones()
        self.assertEqual([z["id"] for z in zones], ["z1", "z2"])
        self.assertEqual(calls[0][2]["timeout"], REQUEST_TIMEOUT)

    async def test_revoke_cert_handles_404_and_already_revoked(self):
        session = MagicMock()
        session.request.side_effect = [
            _FakeResp(404, {"success": False, "errors": [{"message": "Not found"}]}),
            _FakeResp(400, {"success": False, "errors": [{"message": "Certificate is already revoked"}]}),
            _FakeResp(500, {"success": False, "errors": [{"message": "Internal error"}]}),
        ]
        api = CloudflareApi(session, "tok")
        await api.revoke_cert("z1", "c1")
        await api.revoke_cert("z1", "c2")
        with self.assertRaises(CloudflareError):
            await api.revoke_cert("z1", "c3")

    async def test_tunnel_route_preserves_path_rule_and_checks_proxied(self):
        session = MagicMock()
        written_configs = []

        def fake_request(method, url, **kwargs):
            if method == "GET" and url.endswith("/configurations"):
                return _FakeResp(
                    200,
                    {
                        "success": True,
                        "result": {
                            "config": {
                                "ingress": [
                                    {"hostname": "hass.example.com", "path": "/webhook", "service": "http://other:80"},
                                    {"service": "http_status:404"},
                                ]
                            }
                        },
                    },
                )
            if method == "PUT" and url.endswith("/configurations"):
                written_configs.append(kwargs["json"]["config"])
                return _FakeResp(200, {"success": True, "result": {}})
            if method == "GET" and "/dns_records" in url:
                return _FakeResp(
                    200,
                    {
                        "success": True,
                        "result": [{"type": "CNAME", "content": "t1.cfargotunnel.com", "proxied": False}],
                    },
                )
            raise AssertionError(f"Unexpected call {method} {url}")

        session.request.side_effect = fake_request
        api = CloudflareApi(session, "tok")
        with self.assertRaises(CloudflareError) as ctx:
            await api.ensure_tunnel_route("z1", "a1", "t1", "hass.example.com", "http://localhost:8123")
        self.assertIn("not proxied", str(ctx.exception))
        # Path-scoped rule preserved and catch-all still last
        ingress = written_configs[0]["ingress"]
        self.assertEqual(ingress[0]["path"], "/webhook")
        self.assertEqual(ingress[1], {"hostname": "hass.example.com", "service": "http://localhost:8123"})
        self.assertEqual(ingress[2], {"service": "http_status:404"})


class TestCertManager(unittest.IsolatedAsyncioTestCase):
    async def test_p12_roundtrip(self):
        key, csr_pem = _make_csr("hass Test 12345678")
        cert_pem = _self_signed_pem_from_csr(csr_pem)
        p12_bytes = _make_p12(key, cert_pem, "Home Assistant (Test)", "aa11-bb22-cc33-dd44")
        loaded_key, loaded_cert, _ = pkcs12.load_key_and_certificates(p12_bytes, b"aa11-bb22-cc33-dd44")
        self.assertIsNotNone(loaded_key)
        self.assertIsNotNone(loaded_cert)

    async def test_deferred_revocation_and_standalone_survives_catch_up(self):
        hass = _FakeHass()
        entry = ConfigEntry(entry_id="cfg1", domain="cloudflare_mtls", data={CONF_API_TOKEN: "t", CONF_ZONE_ID: "z1"})
        manager = CertManager(hass, entry)

        counter = 0

        async def fake_create_cert(zone_id, csr, days):
            nonlocal counter
            counter += 1
            return {"id": f"cf_{counter}", "certificate": _self_signed_pem_from_csr(csr)}

        manager.api.create_cert = AsyncMock(side_effect=fake_create_cert)
        manager.api.revoke_cert = AsyncMock()

        mobile = ConfigEntry(entry_id="mob1", title="Pixel", domain="mobile_app", data={"device_name": "pixel"})
        hass.config_entries.async_entries.return_value = [mobile]
        await manager.async_seed()

        # First issue
        url1 = await manager.async_issue(mobile)
        self.assertTrue(url1.startswith("http://192.168.1.10:8123/api/cloudflare_mtls/enroll/"))
        manager.api.revoke_cert.assert_not_called()

        # Re-issue: old cert cf_1 should NOT be revoked until downloaded!
        url2 = await manager.async_issue(mobile)
        token2 = url2.rsplit("/", 1)[-1]
        self.assertEqual(manager.data["certs"]["mob1"]["cf_id"], "cf_2")
        self.assertEqual(manager.data["certs"]["mob1"]["previous_cf_id"], "cf_1")
        manager.api.revoke_cert.assert_not_called()

        # Download triggers revocation of cf_1
        await manager.async_mark_downloaded(token2)
        manager.api.revoke_cert.assert_awaited_once_with("z1", "cf_1")
        self.assertNotIn("previous_cf_id", manager.data["certs"]["mob1"])

        # Standalone browser cert survives async_catch_up
        skey, surl, spw = await manager.async_issue_standalone("MacBook")
        self.assertTrue(skey.startswith(STANDALONE_PREFIX))
        self.assertTrue(surl.startswith("http://192.168.1.10:8123/"))
        self.assertTrue(spw)
        manager.api.revoke_cert.reset_mock()
        await manager.async_catch_up()
        manager.api.revoke_cert.assert_not_called()
        self.assertIn(skey, manager.data["certs"])

    async def test_issue_fails_before_cloudflare_when_no_local_url(self):
        hass = _FakeHass(internal_url=None)
        entry = ConfigEntry(entry_id="cfg1", domain="cloudflare_mtls", data={CONF_API_TOKEN: "t", CONF_ZONE_ID: "z1"})
        manager = CertManager(hass, entry)
        manager.api.create_cert = AsyncMock()
        mobile = ConfigEntry(entry_id="mob1", title="Pixel", domain="mobile_app", data={"device_name": "pixel"})
        with self.assertRaises(HomeAssistantError):
            await manager.async_issue(mobile)
        manager.api.create_cert.assert_not_called()

    def test_check_ha_network(self):
        hass = _FakeHass()
        notes = check_ha_network(hass, "hass.example.com")
        self.assertTrue(any("trusted proxies" in n for n in notes))
        self.assertTrue(any("External URL isn't set" in n for n in notes))

        hass.http.trusted_proxies = ["172.30.32.0/23"]
        hass.config.external_url = "https://hass.example.com"
        notes2 = check_ha_network(hass, "hass.example.com")
        self.assertFalse(any("trusted proxies" in n for n in notes2))
        self.assertTrue(any("✅" in n for n in notes2))

    def test_is_private_client_allows_lan_and_tailscale_blocks_public_and_cf(self):
        self.assertTrue(_is_private_client("192.168.1.50", {}))
        self.assertTrue(_is_private_client("100.64.1.2", {}))
        self.assertTrue(_is_private_client("100.127.255.254", {}))
        self.assertTrue(_is_private_client("::ffff:100.80.1.2", {}))
        self.assertFalse(_is_private_client("8.8.8.8", {}))
        self.assertFalse(_is_private_client("100.64.1.2", {"CF-Ray": "abc"}))
        self.assertFalse(_is_private_client("192.168.1.50", {"CF-Connecting-IP": "1.2.3.4"}))
        self.assertFalse(_is_private_client("", {}))

    async def test_enroll_view_end_to_end(self):
        hass = _FakeHass()
        entry = ConfigEntry(entry_id="cfg1", domain="cloudflare_mtls", data={CONF_API_TOKEN: "t", CONF_ZONE_ID: "z1"})
        manager = CertManager(hass, entry)
        manager.api.create_cert = AsyncMock(
            side_effect=lambda z, csr, d: {"id": "cf_1", "certificate": _self_signed_pem_from_csr(csr)}
        )
        manager.api.revoke_cert = AsyncMock()
        hass.data = {"cloudflare_mtls": manager}
        _key, url, _pw = await manager.async_issue_standalone("Laptop")
        token = url.rsplit("/", 1)[-1]

        view = EnrollView()

        def _req(remote, path, headers=None):
            return types.SimpleNamespace(
                app={"hass": hass}, remote=remote, path=path, headers=headers or {}
            )

        # Public IP -> 403
        resp_pub = await view.get(_req("8.8.8.8", f"/api/cloudflare_mtls/enroll/{token}"), token)
        self.assertEqual(resp_pub.kwargs["status"], 403)

        # Cloudflare header -> 403 even on Tailscale IP
        resp_cf = await view.get(_req("100.64.1.2", f"/api/cloudflare_mtls/enroll/{token}", {"CF-Ray": "x"}), token)
        self.assertEqual(resp_cf.kwargs["status"], 403)

        # Unknown token on Tailscale IP -> 404
        resp_404 = await view.get(_req("100.64.1.2", "/api/cloudflare_mtls/enroll/missing"), "missing")
        self.assertEqual(resp_404.kwargs["status"], 404)

        # Valid HTML page on Tailscale IP -> 200 with Firefox HTTP/3 tip
        resp_html = await view.get(_req("100.64.1.2", f"/api/cloudflare_mtls/enroll/{token}"), token)
        self.assertEqual(resp_html.kwargs["content_type"], "text/html")
        self.assertIn("network.http.http3.enable", resp_html.kwargs["text"])

        # Download .p12 -> 200 PKCS#12 and marks downloaded
        resp_p12 = await view.get(_req("100.64.1.2", f"/api/cloudflare_mtls/enroll/{token}/hass.p12"), token)
        self.assertEqual(resp_p12.kwargs["content_type"], "application/x-pkcs12")
        self.assertIn("downloaded", manager.data["links"][token])


if __name__ == "__main__":
    unittest.main()
