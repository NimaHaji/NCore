# NCore — نسخهٔ ۰.۱.۰

NCore ابزاری متنباز برای تبدیل کانفیگهای NPV Tunnel (`.npvt` / `.npvs`) به لینکهای استاندارد VLESS، VMess، Trojan و Shadowsocks و ارائهٔ یک رابط دسکتاپ برای اتصال، پینگ واقعی و تست سرعت است. رابط کاربری با React و Electron بازنویسی شده و موتور رمزگشایی و اتصال در پایتون باقی مانده است.

> NCore به هیچوجه با NapsternetV / NPV Tunnel یا Xray-core وابسته یا تأییدشده توسط آنها نیست. فقط از قالب فایلها و هستهٔ عمومی Xray استفاده میکند.

## فارسی

### قابلیتها

- سه تب: **اتصال**، **کانفیگها**، **تبدیل**.
- مودال «افزودن و مدیریت کانفیگها»: فایل `npvt`، فایل `npvs`، لینک ساب (با نام اختیاری) و کپی از کلیپ بورد.
- هر ساب بهصورت یک **بارِ ابشاری** با نام دلخواه در تب کانفیگها ظاهر میشود؛ دکمهٔ پینگ و رفرش دارد و رفرش کانفیگها را میآورد.
- پینگ واقعی از طریق تونل (نه TCP connect)، تست سرعت، مرتبسازی، حذف و بازگردانی.
- دادههای کاربر (تنظیمات و سابها) در `%APPDATA%\NPV2VLESS` ذخیره میشود و هرگز در گیت قرار نمیگیرد.

### اجرا از سورس

```powershell
cd frontend
npm install
npm run dev
```

حالت توسعه، Vite و Electron و سرور API پایتون (`backend/server.py`) را همزمان بالا میآورد.

نسخهٔ بیلدشده:

```powershell
cd frontend
npm run build
npm start
```

### ساختار

- `backend/` — سرور JSON محلی که موتور Xray و رمزگشاها را در اختیار رابط قرار میدهد.
- `frontend/` — رابط React + Vite + Electron.
- `npvt/` — رمزگشای NPVT/NPVS و مدل سابسکریپشن.
- `gui/` — موتور قدیمی Flet (در حال جایگزینی).
- `core/` — هستهٔ Xray و فایلهای geo.
- `licenses/` — متن کامل مجوزهای طرف سوم.

### مجوزها

کد NCore تحت **MIT** است (`LICENSE`). اجزای طرف سوم تحت مجوزهای خود باقی میمانند؛ جزئیات کامل در [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) است. بهطور خاص: جداول white-box از Pantegnos تحت **AGPL-3.0** و هستهٔ Xray تحت **MPL-2.0** هستند.

---

## English

NCore converts NPV Tunnel exports (`.npvt` / `.npvs`) into standard VLESS,
VMess, Trojan and Shadowsocks share links, and provides a desktop UI for
connecting, real tunneled ping and speed tests. The UI is being rewritten in
React + Electron while the decoding/connection engine stays in Python.

> NCore is not affiliated with or endorsed by NapsternetV / NPV Tunnel or
> Xray-core. It only reads the public file formats and launches the public
> Xray core.

### Features

- Three tabs: **Connect**, **Configs**, **Convert**.
- A universal “Add / manage configs” modal: `.npvt`, `.npvs`, subscription
  URL (with an optional name), or clipboard text.
- Each subscription appears as a collapsible bar in the Configs tab, named
  after the subscription, with ping and refresh actions; refresh loads its
  configs.
- Real end-to-end ping through the tunnel, speed test, sorting, delete and
  restore of excluded configs.
- User data lives in `%APPDATA%\NPV2VLESS` and is never committed to Git.

### Run from source

```powershell
cd frontend
npm install
npm run dev
```

This starts Vite, Electron and the local Python API (`backend/server.py`).

Production build:

```powershell
cd frontend
npm run build
npm start
```

### Layout

- `backend/` — local JSON API wrapping the Xray engine and decoders.
- `frontend/` — React + Vite + Electron UI.
- `npvt/` — NPVT/NPVS decoders and subscription model.
- `gui/` — legacy Flet engine/UI (being replaced).
- `core/` — Xray core and geo data.
- `licenses/` — full third-party license texts.

### License

NCore code is **MIT** licensed (`LICENSE`). Third-party components keep their
own licenses; see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). In
particular, the white-box tables from Pantegnos are **AGPL-3.0** and the Xray
core is **MPL-2.0**.
