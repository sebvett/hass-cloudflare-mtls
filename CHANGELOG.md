# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-23

### Added
- Native mTLS management portal under **Settings → Devices & services → Cloudflare mTLS → Configure** to set up browsers/laptops, issue or rotate phone certificates, revoke certificates or remove devices, adopt existing Cloudflare certificates, and check live Cloudflare and network status.
- Per-device entities on Mobile App and standalone browser devices: **mTLS certificate** status sensor, **Issue mTLS certificate** button, and **Revoke mTLS certificate** button.
- Standalone browser and laptop certificate issuance and lifecycle management.
- Deferred revocation on certificate rotation so the previous certificate stays valid until the new `.p12` is downloaded.
- Initial setup verification (live mTLS/WAF probe, reverse-proxy and External URL checks) with immediate certificate issuance for existing phones or the current browser.
- Pre-filled setup token URL including **Cloudflare Tunnel: Edit** and **API Tokens: Edit** permissions, plus optional WAF blocking for external `/api/mcp` requests.
- Tailscale CGNAT (`100.64.0.0/10`) support on the one-time enroll endpoint alongside local LAN, while continuing to block Cloudflare and public traffic.
- Custom integration brand icon and logo.
- One-tap **Copy** password button on the one-time enroll page.
- Auto-dismissing Home Assistant persistent notifications with direct install links when pressing **Issue mTLS certificate** or when push notifications are unavailable.
- Unit test suite covering issuance, rotation, revocation, enroll access control, and config flow.

### Fixed
- Preserved original Mobile App device names when attaching mTLS entities.
- Used relative UI links for enrollment notifications and improved error handling, storage safety, and cleanup.

## [1.1.1] - 2026-11-18

### Changed
- Trimmed redundant explanatory text from the UI, README, and docstrings while keeping warnings and non-obvious behavior.
- Corrected the Cloudflare dashboard path for WAF custom rules in `README.md`.

## [1.1.0] - 2026-11-18

### Added
- Automatic and manual setup paths in the config flow based on the pasted API token's permissions.
- Automatic Cloudflare configuration: enable client certificates on the hostname, add the WAF blocking rule, optionally route through a remotely managed Cloudflare Tunnel with a proxied DNS record, and self-restrict the API token to **SSL and Certificates: Edit** on the zone.
- Manual setup verification that checks Cloudflare mTLS configuration and probes the hostname without a certificate.
- Home Assistant **Repairs** issues for overly broad API tokens (with in-place restriction or token replacement) and hostnames missing mTLS enforcement, plus a Reconfigure flow to change the hostname.

## [1.0.0] - 2026-11-18

### Added
- Initial release of Cloudflare mTLS for Home Assistant.
- Automatic ECDSA P-256 client certificate issuance via Cloudflare when a `mobile_app` device registers, delivered through a one-time LAN-only `.p12` download page linked from a push notification.
- Automatic certificate revocation in Cloudflare when a Mobile App device is removed from Home Assistant.
- `cloudflare_mtls.issue`, `cloudflare_mtls.revoke`, `cloudflare_mtls.adopt`, and `cloudflare_mtls.list` actions.

[1.2.0]: https://github.com/sebvett/hass-cloudflare-mtls/compare/v1.1.1...v1.2.0
[1.1.1]: https://github.com/sebvett/hass-cloudflare-mtls/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/sebvett/hass-cloudflare-mtls/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/sebvett/hass-cloudflare-mtls/releases/tag/v1.0.0
