# اسکنر امنیت وب | Web Security Scanner

ابزاری آموزشی و **تشخیصی** (Detection-only) برای شناسایی نشانه‌های اولیه‌ی
ضعف‌های امنیتی در برنامه‌های تحت وب، با رابط کاربری PyQt5 دوزبانه
(انگلیسی/فارسی) و دارک‌تم مشکی/سبز.

## ⚠️ محدوده‌ی قانونی و اخلاقی

این ابزار **فقط** برای استفاده روی وب‌سایت‌ها/سامانه‌هایی طراحی شده که شما
مالک آن‌ها هستید یا مجوز کتبی صریح برای تست دارید. استفاده از این ابزار روی
سامانه‌های دیگران بدون مجوز، می‌تواند طبق قوانین کشور شما جرم محسوب شود.

## چه کاری انجام می‌دهد؟

### اسکنر وب (۱۹ چک) — تب Scanner
Security Headers، SQL Injection (Error/Boolean/Time-based)، XSS بازتابی،
LFI/Path Traversal، کوکی ناامن، CORS، Open Redirect، Mixed Content، گواهی
TLS، HTTP Methods خطرناک، Directory Listing، HTTP→HTTPS Redirect، افشای
خطای verbose، کیفیت CSP، نسخه‌ی قدیمی TLS، افشای Secret در JS، افشای
robots.txt، کشف/تست فرم، فینگرپرینت تکنولوژی.

هر یافته شامل طبقه‌بندی **OWASP Top 10** و شناسه‌ی **CWE** است.

**پروفایل‌های آماده:** Quick (۵ چک سریع) / Standard (۱۳ چک متعادل، پیش‌فرض)
/ Full (همه‌ی ۱۹ چک) / Custom (انتخاب دستی).

### شناسایی شبکه/میزبان — تب Recon
Directory Discovery، Subdomain Discovery (DNS)، Site Crawl (خزیدن سایت)،
Port Scan (TCP Connect سبک)، و اسکن دقیق با **nmap** (در صورت نصب‌بودن روی
سیستم؛ `-sT -sV`، بدون script اکسپلویت و بدون نیاز به دسترسی root).

### اطلاعات آسیب‌پذیری
تطبیق نسخه‌ی نرم‌افزار شناسایی‌شده (از nmap/fingerprint) با دیتابیس عمومی
**CVE/NVD** (قابل فعال/غیرفعال‌سازی در تب Settings؛ فقط اطلاعاتی، بدون
exploit).

### گزارش‌گیری — تب Report
امتیاز ریسک کلی (۰-۱۰۰ + گرید A-F)، مدیریت وضعیت هر یافته (باز/تایید‌شده/
مثبت‌کاذب/رفع‌شده)، خروجی HTML/PDF/JSON، ذخیره در تاریخچه.

### تاریخچه — تب History
ذخیره‌ی خودکار/دستی نتیجه‌ی هر اسکن و مقایسه‌ی دو اسکن (چی جدید/رفع‌شده/
باقی‌مانده).

## چه کاری انجام نمی‌دهد؟ (عمداً حذف شده)

این ابزار عمداً فاقد قابلیت‌های زیر است، چون این‌ها «ابزار حمله» محسوب
می‌شوند نه «ابزار تشخیصی»:
- استخراج/دامپ خودکار داده از دیتابیس، تکنیک‌های WAF bypass
- Brute-Force پسورد یا فرم لاگین
- اجرای NSE script از دسته‌ی vuln/exploit در nmap، یا تشخیص OS (`-O`)

## بهینه‌سازی‌های عملکردی

- **Session Pooling:** یک `requests.Session` مشترک (با connection pooling
  و retry/backoff خودکار) برای کل یک اجرای اسکن استفاده می‌شود، به‌جای
  باز کردن اتصال TCP/TLS جداگانه برای هر چک.
- **اجرای موازی:** چک‌های مستقل تب Scanner به‌صورت هم‌زمان (نه پشت‌سرهم)
  اجرا می‌شوند؛ تعداد تردها از تنظیمات Threads خوانده می‌شود.
- **Pre-flight Check:** قبل از اجرای موازی همه‌ی چک‌ها، یک درخواست سریع
  در دسترس‌بودن هدف را تایید می‌کند تا در صورت خاموش‌بودن هدف، به‌جای
  تایم‌اوت جداگانه‌ی هر چک، بلافاصله و با پیام واضح متوقف شود.

## نصب و اجرا

```bash
pip install -r requirements.txt
python main.py
```

برای اسکن دقیق‌تر پورت/سرویس (تب Recon → Nmap Scan)، نصب `nmap` روی سیستم
لازم است (اختیاری؛ در نبود آن، اسکنر پورت داخلی fallback استفاده می‌شود):
- Windows: nmap.org
- macOS: `brew install nmap`
- Linux (Debian/Ubuntu): `sudo apt install nmap`

## ساختار پروژه

```
project/
├── main.py                     # نقطه ورود برنامه
├── gui/
│   ├── main_window.py          # پنجره اصلی، منو، ۸ تب، سوییچ زبان زنده
│   ├── tabs/                   # هر تب در یک فایل مجزا (Target/Scanner/
│   │                           #   SQLi/Recon/Settings/Logs/Report/History)
│   └── widgets/                # پنل لاگ رنگی + کلاس پایه QThread
├── core/
│   ├── i18n.py                 # دیکشنری مرکزی ترجمه EN/FA
│   ├── utils.py                # Session pooling، retry، اعتبارسنجی URL
│   ├── vuln_classification.py  # طبقه‌بندی OWASP/CWE هر نوع آسیب‌پذیری
│   ├── header_checker.py / sqli_detector.py / xss_detector.py /
│   │   lfi_detector.py / misc_checks.py   # ۱۹ چک اسکنر وب
│   ├── recon.py / crawler.py / port_scanner.py / nmap_scanner.py
│   ├── form_scanner.py / fingerprint.py
│   ├── cve_lookup.py           # تطبیق با NVD
│   ├── risk_score.py           # امتیاز ریسک کلی
│   ├── scan_history.py         # ذخیره/مقایسه‌ی تاریخچه
│   └── report_generator.py     # خروجی HTML/PDF/JSON
└── resources/
    └── style.qss                # دارک‌تم مشکی/سبز
```

## Headless HTTP posture assessment

```powershell
python scan_cli.py https://your-authorized-host.example --crawl-pages 25 --output report.json --fail-on medium
```

The CLI checks response headers, cookies, CSP and mixed content using GET requests.
Crawling is optional and bounded by the page budget and a depth of two. The
JSON report includes discovered URLs when crawling is enabled. Exit codes are
0 for a completed assessment, 1 when the selected finding threshold is met,
and 2 for command or transport errors. Start the desktop app with `python main.py`.

HTTP checks stay within the configured origin. The standard HTTP-to-HTTPS
upgrade on the same hostname is allowed. The dedicated HTTPS redirect check
inspects the first HTTP response separately without forwarding scan credentials.

Run the local regression suite with `python -m unittest discover -s tests -v`.

## Entry map and finding retests

In Recon, select Crawl and run it. The result list shows pages, forms and
parameter names within the target HTTP scope. Select a GET parameter and click
Prepare SQLi check. Start the check in SQLi to see status codes, elapsed time,
body lengths and bounded text differences. POST form fields appear in the map
as discovery results.

The Report tab shows confidence separately from severity. Select an eligible
finding and click Retest. SQLi retests repeat the original technique on its
original parameter and show the previous and current comparisons. Header,
cookie, CORS, mixed-content and CSP findings rerun their originating check and
show matching evidence. A signal that does not recur in one run still needs
manual verification. JSON exports and history can contain short excerpts of
HTTP responses for SQLi findings.

## Browser extension (Chrome and Edge)

1. Extract the package and start `python main.py` from the project directory.
2. In Chrome open `chrome://extensions`, or in Edge open `edge://extensions`.
   Turn on Developer mode, choose **Load unpacked**, and select
   the extracted `browser_extension` folder.
3. In the desktop app, apply the target in **Target**, then open **Request
   Review** and click **Copy browser pairing code**.
4. Open DevTools on the target page and select **WSA Bridge**. It may be in the
   overflow menu. Paste the pairing code, interact with the target, then click
   **Refresh requests**.
5. Select a query, form or JSON request, inspect its transfer preview and click **Send selected
   request to desktop**. The app opens the imported request for review. To
   replay it or test a field, start the desired check in the desktop app.

The receiver listens on loopback only while paired and accepts requests for
the configured target. Browser headers other than the supported content type are
omitted. Query parameters and body values are included as previewed.
Disconnect in the desktop app to invalidate the pairing code.


## Shared SQLi workbench

GET query fields, URL-encoded forms and nested JSON fields now use the same
bounded transport and evidence engine. Duplicate query/form field occurrences
are preserved and can be selected individually.

In **Request Review**, import the request, choose a field and select an
**error**, **boolean** or **time** check. Choose **Generic / unknown** for
database-independent error/boolean checks, or a specific **MySQL / MariaDB**,
**PostgreSQL** or **SQL Server** timing profile. A selected profile is a test
choice. Any database hint is recorded separately from the observed error.

The matrix shows **not run**, **signal**, **no signal**, **incomplete** or
**skipped**. Coverage counts completed checks for the current request and
selected profile. Redirects, blocked requests, unstable controls, truncated
responses and timeouts remain incomplete. The generic profile skips the time
check. Error signals require a repeated new database error. Boolean signals
require a control-matching true response and a repeated false response.
Timing signals require a repeated three-second delay in reverse order.

Choose the same matrix cell and run it again to compare the previous and
current evidence. Report's **Retest** action restores the original request
within the same desktop session. Imported request snapshots are kept in memory
for at most 100 findings. To retest after restarting, import the original
request again. **Export coverage** saves statuses, reasons, method and endpoint,
without request body values, query values, authorization headers or response
excerpts. The ordinary finding report retains its bounded evidence excerpts.

The browser extension can now transfer GET query requests, URL-encoded forms
and JSON requests. Reload the updated extension folder after upgrading.

### Local generated-data lab

From the project directory, run:

```powershell
python tests/sql_lab.py
```

The lab binds to `127.0.0.1:8765` and creates an in-memory SQLite table for
each request. Set the desktop target to `http://127.0.0.1:8765`. In **SQLi**,
compare these two query URLs using **Generic / unknown**:

- `http://127.0.0.1:8765/vulnerable?id=1`
- `http://127.0.0.1:8765/safe?id=1`

The first assembles a SQL string. The second uses a parameterized query.
The lab accepts POST forms with `id=1` and JSON
`{"filters":{"id":"1"}}` at those same paths for Request Review.
Use Ctrl+C in the lab terminal to stop it.

The regression suite exercises real SQLite queries over all three transports,
desktop matrix/export/retest flows, and deterministic timing fixtures for each
profile. PostgreSQL and SQL Server timing fixtures validate pairing and jitter
handling; they do not establish compatibility with a live database deployment.

Profile syntax references:

- [PostgreSQL delay functions](https://www.postgresql.org/docs/current/functions-datetime.html#FUNCTIONS-DATETIME-DELAY)
- [SQL Server WAITFOR](https://learn.microsoft.com/en-us/sql/t-sql/language-elements/waitfor-transact-sql)
