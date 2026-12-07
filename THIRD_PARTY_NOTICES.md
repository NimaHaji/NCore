# Third-party notices / اسناد مجوزهای طرف سوم

NCore itself is licensed under the MIT License (see `LICENSE`). The
components below are **not** relicensed by this project. Their original
licenses and copyright notices remain in force.

## AGPL-3.0-only — Pantegnos white-box tables

Files: `npvt/assets/npvs/*.bin*`, `npvt/assets/npvs/provenance.json`, and the
white-box table data under `tables.json` that is derived from the same source.

Upstream: <https://github.com/FrontierTM/Pantegnos>
Commit: `1bb2a6743e6d1dc85e9d5e38edad68975ad1fc37`
License: GNU Affero General Public License v3.0 only.

Full license text: `licenses/AGPL-3.0.txt`.

These files are distributed under AGPL-3.0. If you redistribute a build that
contains them, you must comply with AGPL-3.0, including providing the
Corresponding Source of the covered work.

## MPL-2.0 — Xray-core

Files: `core/xray.exe`, `core/geoip.dat`, `core/geosite.dat`.

Upstream: <https://github.com/XTLS/Xray-core>
Version pinned in this repository: `v26.1.23` (newer releases removed the
`allowInsecure` field required by legacy NPV Tunnel configs).

Full license text: `licenses/MPL-2.0.txt`.

Xray-core is a separate program distributed under MPL-2.0. NCore launches it
as a child process; it is not a derivative work of NCore. The upstream source
is available at the URL above.

## OFL-1.1 — Inter font

Files: `assets/fonts/Inter-Regular.ttf`, `frontend/src/assets/fonts/Inter-Regular.ttf`.

Upstream: <https://rsms.me/inter/>
License: SIL Open Font License 1.1.

Full license text: `licenses/OFL-1.1.txt` (also `assets/fonts/OFL-Inter.txt`).

## IRANSans Web

Files: `assets/fonts/IRANSansWeb-*.ttf`, `frontend/src/assets/fonts/IRANSansWeb-*.ttf`.

These font files were inherited from the original application assets. No
license text was bundled with them. Upstream is <https://fontiran.com/>.
**Verify the current license terms with the font author before commercial
redistribution.** If you need an unambiguously permissive Persian font,
replace these files with an OFL-licensed font and update `FONT_FILES` in
`gui/main.py` and the `@font-face` rules in `frontend/src/styles.css`.

## Build-time / development dependencies (not shipped in the source archive)

- React, React DOM, Vite, `@vitejs/plugin-react`, Electron, `concurrently`,
  `wait-on` — MIT. Versions are pinned in `frontend/package-lock.json`.
- PyInstaller — GPL-2.0-or-later with bootloader exception (used only to build
  the legacy portable package).
- Flet — Apache-2.0 (legacy desktop UI; being replaced by React/Electron).

The full license texts for these packages are available in their respective
upstream repositories and in `frontend/node_modules` after `npm install`.

## Excluded material

`references/`, `subs/`, `*.npvt`, `*.npvs`, `*.zip`, `*.rar`, `build/`, `dist/`,
`node_modules/` and AI-assistant files are intentionally git-ignored and are
not part of this release.
