# proxyctl

<p dir="rtl" lang="fa">**ابزاری سبک برای مدیریت گره‌های پراکسی و سنجش عملکرد آن‌ها از طریق خط فرمان.**</p>

<p dir="rtl" lang="fa">با proxyctl می‌توانید گره‌ها را مدیریت کنید، آن‌ها را با sing-box و Xray و Mihomo آزمایش کنید و پیش از انتخاب، تأخیر و سرعت دانلود و آپلود را مقایسه کنید.</p>

**مطالعه به زبان:** [English](README.md) · فارسی · [Русский](README.ru.md) · [简体中文](README.zh-CN.md)

---

## چه قالب‌ها و فایل‌هایی قابل واردسازی هستند؟

مستندات فعلی فرمان واردسازی Proxyctl این ورودی‌ها را پوشش می‌دهد:

| نوع ورودی | محتوای پشتیبانی‌شده |
|---|---|
| فایل متنی مانند `.txt` | یک لینک پراکسی پشتیبانی‌شده در هر خط |
| اشتراک متنی Base64 | فقط زمانی رمزگشایی می‌شود که خروجی به‌وضوح فهرست لینک‌ها یا پروفایل JSON/YAML پشتیبانی‌شده باشد |
| JSON مربوط به sing-box | گره‌های پراکسی شناخته‌شده در `outbounds[]` |
| JSON مربوط به Xray | گره‌های پراکسی شناخته‌شده در `outbounds[]` |
| YAML مربوط به Mihomo / Clash | گره‌های پراکسی شناخته‌شده در `proxies[]` |

طرح‌های لینک مستندشده عبارت‌اند از **VLESS، VMess، Trojan، Shadowsocks SIP002 و Hysteria2**.

فایل پیکربندی ممکن است علاوه بر گره‌ها، شامل قوانین مسیریابی، DNS، ورودی‌ها، گروه‌ها و تنظیمات سطح پروفایل باشد. این موارد به‌طور خودکار به گره مستقل تبدیل نمی‌شوند. همچنین قابل‌خواندن بودن یک گره به معنی سازگاری آن با همه هسته‌ها نیست.

کتابخانه جداگانه [proxy-importers](https://github.com/hosmaznazfar/proxy-importers) علاوه بر لینک‌ها و قالب‌های JSON/YAML، importer مربوط به OpenVPN با پسوند `.ovpn` را در feature با نام `ovpn` ارائه می‌کند. این قابلیت به‌تنهایی به معنی یکپارچه‌شدن آن با فرمان واردسازی CLI در Proxyctl نیست.

قالب‌های اختصاصی برنامه‌ها مانند NPVS/NPVT، HTTP Injector (`.ehi`), HTTP Custom (`.hc`)، TLS Tunnel (`.tls`)، Dark Tunnel (`.dark`) و ZIVPN (`.ziv`) در حال حاضر به‌عنوان قابلیت پشتیبانی‌شده CLI اعلام نمی‌شوند. جزئیات را در [جدول کامل قالب‌ها](docs/IMPORT_FORMATS.md) ببینید.

## شروع کار

### ۱. ساخت برنامه

نسخه‌ای از Rust را نصب کنید که با `rust-toolchain.toml` پروژه سازگار باشد:

```sh
git clone https://github.com/hosmaznazfar/proxyctl.git
cd proxyctl
cargo build --release
```

فایل اجرایی در `target/release/proxyctl` ساخته می‌شود.

### ۲. نصب هسته پراکسی

```sh
proxyctl setup
```

یا یک هسته را انتخاب کنید:

```sh
proxyctl setup --core sing-box
proxyctl setup --core xray
proxyctl setup --core mihomo
```

### ۳. افزودن و واردسازی گره‌ها

```sh
proxyctl add "vless://..."
proxyctl import ~/Documents/servers.txt
proxyctl import ~/Documents/profile.json
proxyctl import ~/Documents/config.yaml
proxyctl list
proxyctl show 1
```

فایل منبع تغییر نمی‌کند و اطلاعات محرمانه در خروجی معمول پوشانده می‌شوند.

### ۴. آزمایش و مقایسه

```sh
proxyctl test --node 1 --all-cores
proxyctl report
proxyctl report --history
proxyctl report --compare
```

### ۵. اتصال برنامه‌ها

```sh
proxyctl use 1 --core sing-box
proxyctl status
proxyctl stop
```

حالت معمول به‌صورت پیش‌فرض پراکسی محلی SOCKS5 و HTTP را روی `127.0.0.1:10909` ارائه می‌کند. برنامه‌های موردنظر را خودتان به این نشانی متصل کنید.

## رفتار شبکه و امنیت

حالت معمول به دسترسی مدیر نیاز ندارد، پراکسی سراسری سیستم را فعال نمی‌کند و تنظیمات DNS، مسیرهای شبکه یا فایروال را تغییر نمی‌دهد.

**حالت TUN آزمایشی است** و به دسترسی بالاتر نیاز دارد. پیش از فعال‌سازی، محدودیت‌ها و خطرهای آن را بررسی کنید.

## راهنما و وضعیت پروژه

برای راهنمای فرمان‌ها اجرا کنید:

```sh
proxyctl --help
proxyctl import --help
proxyctl test --help
```

مدیریت گره‌ها، نصب هسته‌ها، آزمایش، گزارش‌ها و پراکسی محلی در جریان اصلی پروژه پیاده‌سازی شده‌اند. TUN همچنان آزمایشی است.

## مجوز

این مخزن هنوز فایل مجوز منتشرشده یا مجوز اعلام‌شده در فراداده بسته ندارد. تا زمان افزودن مجوز رسمی، استفاده مجدد یا بازتوزیع کد را مجاز فرض نکنید.
