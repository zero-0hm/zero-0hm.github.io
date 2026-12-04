# سایت صفر اهم (0hm.ir) – نسخه کاملاً آفلاین

HTML + Bootstrap 5 + CSS (بدون JavaScript سفارشی). هیچ فایلی از اینترنت (CDN) بارگذاری نمی‌شود.

```
zerohm-site/
├── index.html           (فارسی، RTL)
├── en/index.html        (English, LTR)
├── css/style.css
└── assets/
    ├── img/             تصاویر
    ├── fonts/           وزیرمتن + Inter (محلی)
    └── vendor/
        ├── bootstrap/       (Bootstrap 5.3.3: css, rtl css, js)
        └── bootstrap-icons/ (v1.11.3)
```

- با دابل‌کلیک روی index.html بدون سرور و بدون اینترنت اجرا می‌شود.
- تصاویر از روی طرح اولیه برش خورده‌اند؛ با عکس‌های اصلی هم‌نام جایگزین کنید.
- لینک‌های «دانلود کاتالوگ» و «مشاهده جزئیات» فعلاً `#` هستند.

## آدرس بدون index.html
- لینک‌های داخلی به `/` و `/en/` اشاره می‌کنند و فایل `.htaccess` آدرس‌های `/index.html` و `/en/index.html` را با ریدایرکت ۳۰۱ به آدرس تمیز می‌برد (Apache / LiteSpeed / cPanel).
- اگر هاست Nginx است، داخل بخش `server` اضافه کنید:
```
index index.html;
location ~ ^(.*/)index\.html$ { return 301 $1; }
```
- نکته: روی کامپیوتر با دابل‌کلیک (file://) دکمه‌ی زبان پوشه را باز می‌کند و نه صفحه را؛ برای تست محلی از یک سرور ساده (مثلاً `python -m http.server`) استفاده کنید.
