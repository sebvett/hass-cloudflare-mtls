# Cloudflare mTLS for Home Assistant

Put Home Assistant behind Cloudflare with **mutual TLS** and let the companion app
(and your browsers/laptops) through automatically: every app install gets its own
client certificate when it first registers, and loses it when the install is removed.

## How it works

1. A phone installs the Home Assistant app and signs in **on the local network**.
2. The integration sees the new `mobile_app` registration, generates an ECDSA P-256
   key, has Cloudflare sign a certificate for it, and packs both into a
   password-protected `.p12`.
3. The phone gets a notification: **Remote access certificate → Install** (if push
   notifications aren't available, Home Assistant posts a persistent notification
   instead). The link opens a one-time page on Home Assistant's *local* URL (accessible
   over your local LAN or private VPNs such as Tailscale `100.64.0.0/10`, while
   blocking Cloudflare and public traffic) with a one-tap **Copy** button for the
   password and the `.p12` download.
4. When the device is removed from Home Assistant (Settings → Devices & services →
   Mobile App → device → Delete, or via the integration's **Configure** menu), its
   certificate is revoked in Cloudflare.

## Requirements

- Home Assistant 2026.11 or later
- A Cloudflare zone serving Home Assistant
- An existing way to reach Home Assistant from Cloudflare (for example a remotely
  managed **Cloudflare Tunnel** already running via `cloudflared` / the Cloudflare
  Tunnel add-on, or your own reverse proxy)
- Home Assistant configured to trust your reverse proxy (**Settings → System →
  Network**: *Trust X-Forwarded-For* and *Trusted proxies*)

## Installation

**Marketplace / HACS (custom repository):** add
`https://github.com/sebvett/hass-cloudflare-mtls` as a custom repository of type
*Integration*, install **Cloudflare mTLS**, and restart Home Assistant.

**Manual:** copy `custom_components/cloudflare_mtls` into your Home Assistant
`config/custom_components/` folder and restart.

## Setup

Add the integration under **Settings → Devices & services → Add integration →
Cloudflare mTLS** and paste a Cloudflare API token.

### Automatic: use the pre-filled setup token

Click the **Pre-filled setup token** link right in the setup form — it pre-selects
**SSL and Certificates: Edit**, **Firewall Services: Edit**, **DNS: Edit**,
**Zone: Read**, **Cloudflare Tunnel: Edit**, and **API Tokens: Edit**.

The integration then:

1. requires client certificates on the hostname
2. adds a WAF custom rule that blocks requests without a valid, unrevoked
   certificate, and optionally blocks external access to Home Assistant's `/api/mcp`
   endpoint on that hostname (recommended unless you intentionally expose MCP
   externally)
3. adds the hostname to the chosen tunnel's public hostnames and creates its proxied
   DNS record
4. **restricts its own token** to **SSL and Certificates: Edit** on that zone
5. probes `https://<hostname>/manifest.json` without a certificate to confirm
   Cloudflare blocks it, checks Home Assistant's reverse-proxy and External URL
   settings, and lets you issue certificates immediately for existing phones or the
   computer you're using

If the token isn't allowed to edit itself (or self-restriction fails), **Repairs**
asks you to swap it for a restricted one afterwards.

### Manual: set up Cloudflare yourself

Use a token with only **SSL and Certificates: Edit** on the zone, and set up
Cloudflare by hand:

1. Route the hostname to Home Assistant (for example as a tunnel public hostname).
2. SSL/TLS → Client Certificates → Hosts: add the hostname.
3. Security → Security rules → Create rule → Custom rules: action *Block*, expression:

   ```
   (http.host eq "hass.example.com" and (not cf.tls_client_auth.cert_verified or cf.tls_client_auth.cert_revoked))
   ```

   `cert_verified` stays true for revoked certificates, so keep the `cert_revoked`
   check. Without the rule, mTLS alone doesn't block anything.

The integration checks this setup when you enter the hostname.

### After setup: set your External URL

Make sure Home Assistant's **External URL** (**Settings → System → Network**) and
the Companion App's **Home Assistant URL** are set to `https://<your-hostname>`, with
your local IP/URL configured for your home Wi-Fi SSID.

## Managing certificates & devices

Everything is built directly into Home Assistant's native UI:

- **Management portal (`Settings → Devices & services → Cloudflare mTLS → Configure`):**
  - **Set up this device (browser / laptop):** mints a standalone certificate and
    shows the one-time local install link and password immediately.
  - **Issue certificate for a phone / app:** issue or rotate certificates for one or
    more existing phones. When rotating, the old certificate stays valid until the
    new `.p12` is downloaded.
  - **Revoke certificate or remove device:** revoke any phone or browser certificate
    in Cloudflare, with an option to remove the Mobile App device from Home Assistant
    at the same time.
  - **Adopt existing Cloudflare certificate:** link a dashboard-created certificate
    to a phone so it's revoked if the phone is removed.
  - **Check Cloudflare & network status:** re-run the live mTLS/WAF probe, proxy
    check, and list all active certificates and pending links.
- **Per-device controls:** every Mobile App device (and every standalone browser
  device) gets a native **mTLS certificate** status sensor, **Issue mTLS certificate**
  button, and **Revoke mTLS certificate** button directly on its device page. Pressing
  **Issue mTLS certificate** also creates an auto-dismissing Home Assistant
  notification with a direct install link.

## Actions

You can also automate everything from **Developer tools → Actions** or automations:

| Action | What it does |
|---|---|
| `cloudflare_mtls.issue` | Issue a new certificate for a `device_id` (app or browser) or a new standalone `name`. Returns the local link. |
| `cloudflare_mtls.revoke` | Revoke a device's certificate (and remove standalone devices from HA). |
| `cloudflare_mtls.adopt` | Record an existing Cloudflare certificate as a Mobile App device's, so it's revoked with the device. |
| `cloudflare_mtls.list` | List app installs and standalone devices, their certificate IDs, and any pending links. |

## Installing the certificate

**Android:** tap **Copy**, download `hass.p12`, and open it. If the phone won't
install it from there, use Settings → Security & privacy → More security settings →
Encryption & credentials → Install a certificate → **VPN & app user certificate**.

**iOS:** tap **Copy**, download `hass.p12` to Files, and import it in the Home
Assistant app's server settings (client certificate). iOS doesn't present the
certificate for background requests, so location and sensor updates won't reach Home
Assistant through Cloudflare. The app works normally in the foreground.

**macOS / Windows / Chrome:** tap **Copy**, download `hass.p12`, and double-click it
to import into your system keychain / Personal certificate store (on Linux Chrome,
import under Settings → Certificates → Your certificates). Restart the browser and
pick the certificate when prompted.

**Firefox:** tap **Copy**, download `hass.p12`, and import it under Settings →
Privacy & Security → Certificates → Manage Certificates → Your Certificates → Import.
If Firefox doesn't prompt for the certificate, open `about:config`, temporarily set
`network.http.http3.enable` to `false`, then fully quit and reopen Firefox. Once you
select the certificate and Firefox remembers it for the site, you can re-enable HTTP/3
and it will continue working.

## Troubleshooting

- **`403 Forbidden` on the enroll link:** you must be on your local LAN or a private
  VPN such as Tailscale (`100.64.0.0/10`) — Cloudflare and public traffic are blocked.
  If you're on a local network behind a local reverse proxy, make sure *Trust
  X-Forwarded-For* and *Trusted proxies* are set.
- **`403 Forbidden` in the app after installing the certificate:** a newly issued
  certificate or WAF rule can take a few minutes to propagate in Cloudflare. Also
  confirm client certificates are enabled for the hostname (**Configure → Check
  Cloudflare & network status**).
- **No push notification arrived:** apps without push registration (for example
  minimal/F-Droid Android builds) receive a Home Assistant persistent notification
  with the link instead. You can also view pending links via **Configure → Check
  Cloudflare & network status** or `cloudflare_mtls.list`.
- **Webhooks / third-party callbacks:** the WAF rule blocks *all* requests without a
  valid client certificate, including external webhooks, Alexa/Google Assistant, and
  unauthenticated scripts. Use a separate hostname or add a Cloudflare WAF bypass
  rule if you need external webhook endpoints.

## Notes

- Certificates are valid for 10 years. Cloudflare allows 100 active client
  certificates per zone by default.
- A newly issued certificate can take a few minutes before Cloudflare accepts it.
- The certificate is generated on your Home Assistant host. Until it's downloaded or
  expires, the `.p12` and its password are kept in `.storage/cloudflare_mtls`.

## License

MIT
