# Asha Scanner — Linux Desktop v0.8.10

پکیج آماده‌ی نصب برای لینوکس دسکتاپ (GUI کامل + موتورهای VPN).

## نصب

```bash
cd pkg          # یا هرجا extract کردی
sudo make install-style   # دستورات پایین اجرا می‌شن:
```

معادل دستی (اگر script اجرا نکردی):

```bash
sudo install -m 0755 asha-linux /usr/local/bin/asha-linux
sudo install -m 0755 bin/xray bin/aether bin/tun2socks bin/asha-net-helper /usr/local/bin/
sudo setcap cap_net_admin,cap_net_bind_service=+ep /usr/local/bin/tun2socks
# فقط برای کاربر فعلی (نه همه‌ی کاربران سیستم) — Only for the current user, never ALL:
echo "$USER ALL=(root) NOPASSWD: /usr/local/bin/asha-net-helper" > /tmp/asha-sudoers
sudo visudo -cf /tmp/asha-sudoers && sudo install -m 0440 -o root -g root /tmp/asha-sudoers /etc/sudoers.d/asha-scanner
rm -f /tmp/asha-sudoers
sudo cp asha-scanner.desktop /usr/share/applications/
sudo cp icon.png /usr/share/icons/hicolor/256x256/apps/asha-scanner.png
sudo update-desktop-database
```

بعد از نصب، **Asha Scanner** توی منوی برنامه‌ها ظاهر می‌شه.

## اجرا بدون نصب

```bash
./asha-linux          # پنجره‌ی GUI باز می‌شه
```

باینری‌های کمکی (aether / tun2socks / xray / asha-net-helper) باید کنارش
توی `bin/` یا `/usr/local/bin/` باشن — همون پوشه‌ی pkg همین کارو می‌کنه.

## نکته‌های مهم

- اتصال اول ممکنه تا ~۷۵ ثانیه «Establishing tunnel…» بمونه — ثبت‌نام
  هویت WARP روی اپراتورهای فیلترکننده طبیعیه. دکمه‌ی پاور حین اتصال = لغو.
- پیام‌های خطا حالا دلیل واقعی هستن (خروجی خود هسته‌ها).
- after disconnect, IPv6 و DNS به حالت عادی برمی‌گردن.

## محتویات

- `asha-linux` — برنامه‌ی اصلی (GUI + CLI)
- `bin/aether` — هسته‌ی Aether v2.4.0
- `bin/xray` — Xray core (SHARD)
- `bin/tun2socks` — badvpn tun2socks (TUN → SOCKS)
- `bin/asha-net-helper` — ابزار privileged شبکه (sudoers)
- `bin/pt/` — pluggable transports (psiphon / lyrebird)
- `bin/geoip.dat`, `bin/geosite.dat` — دیتابیس‌های geo
- `LICENSES/` — لایسنس‌های ثالث
