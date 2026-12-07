# Changelog

All notable changes to NCore are documented here.

## [0.1.0] - 2026-12-07

### Added

- Initial open-source release under the **NCore** name.
- React + Electron UI with three tabs: Connect, Configs and Convert.
- Universal add-modal for `.npvt`, `.npvs`, subscription URLs (optional name)
  and clipboard text.
- Collapsible subscription bars in the Configs tab with ping and refresh.
- Local Python JSON API (`backend/server.py`) wrapping the decoders, Xray
  runner, tunneled health check, speed test and system proxy.
- Real end-to-end ping through the tunnel and download speed test.
- Subscription store with refresh, load, delete and restore of exclusions.
- Bilingual README (Persian / English) and `THIRD_PARTY_NOTICES.md`.
- Full license texts for AGPL-3.0, MPL-2.0 and OFL-1.1 under `licenses/`.

### Changed

- Replaced the legacy Flet UI with React/Electron; the Flet engine remains
  under `gui/` until every feature is migrated.
- Renamed the portable build artifacts from `NPV2VLESS` to `NCore`.

### Notes

- Third-party components keep their own licenses: Pantegnos white-box tables
  (AGPL-3.0-only), Xray-core (MPL-2.0), Inter font (OFL-1.1).
- User data is stored in `%APPDATA%\NPV2VLESS` and is git-ignored.
