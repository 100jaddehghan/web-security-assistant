# Web Security Assistant

A desktop app for checking web security, with a Chrome and Edge extension.
Built with Python and PyQt5. The interface supports English and Persian.
Use it on systems you own or have permission to test.

## Screenshots

Scanner results and the next-step guide, using the local practice lab.

![Scanner results in the desktop app](docs/screenshots/scanner.png)

Request Review with a nested JSON field, coverage table and response comparisons.

![SQLi request review using generated lab data](docs/screenshots/request-review.png)

## Install and start

Use Python 3.10 or later. Open the repository folder and run:

```bash
python -m pip install -r requirements.txt
python main.py
```

For the release ZIP, open its project folder first. Install Nmap to use
its service and version checks. A built-in TCP port scanner is also available.

## Features

- Scanner checks security headers, SQL injection, reflected XSS, path traversal,
  cookies, CORS, redirects, mixed content, TLS, HTTP methods, directory listings,
  error messages, CSP, possible secrets in JavaScript, robots.txt and forms.
- Recon discovers paths, DNS subdomains, linked pages and open TCP ports.
  Optional Nmap checks identify services. NVD lookups show possible CVE matches.
- SQLi compares control and test responses for URL parameters.
- Request Review imports query, form and JSON requests for field-level checks.
- Report shows evidence, confidence, a risk score and target details.
  It supports selected retests and HTML, PDF and JSON exports.
- History saves results and compares scans of the same target.

## Basic workflow

1. Set the target and connection settings in Target.
2. Run Scanner, or discover pages and ports in Recon.
3. Read the next-step suggestion below the scan results.
4. Open Report to review evidence and choose an available retest.
5. Use Request Review to test a specific request and field.

Crawl lists pages, forms and parameter names. Select a GET parameter and click
Prepare SQLi check to open it in SQLi. POST form fields are also listed.

HTTP requests stay within the configured origin. A standard HTTP-to-HTTPS
upgrade on the same host is allowed. The HTTPS redirect check inspects its
first redirect with a separate HTTP request.

## SQL injection checks

Query parameters, URL-encoded forms and nested JSON fields use one engine.
Repeated query and form fields can be selected individually.

In Request Review, import an HTTP request with a full URL, select a field,
choose a profile and an error, boolean or time check, then run it.

Generic / unknown supports error and boolean checks. MySQL / MariaDB,
PostgreSQL and SQL Server profiles add database-specific timing checks.
The selected profile is your test choice. Database hints from errors are
recorded separately.

The engine compares control responses first. Error signals must repeat.
Boolean checks compare true and false responses against the control.
Timing checks repeat a three-second delay in reverse order.

| Status | Meaning |
| --- | --- |
| not run | The check has not started. |
| signal | A repeatable sign was found and needs review. |
| no signal | The completed check found no matching sign. |
| incomplete | The response was blocked, unstable, truncated, redirected, or failed. |
| skipped | The profile does not support this check. |

Coverage counts completed checks for the current request and selected profile.
The generic profile skips timing checks. A risk score or coverage percentage
does not measure the chance of gaining access to a system.

Run the same cell again to compare previous and current results. Retest in
Report restores an imported request during the same app session. Up to 100
request copies are held in memory. Import the original request again after
restarting.

Export coverage saves statuses, reasons, method and endpoint. It omits body
values, query values, authorization headers and response excerpts. Regular
finding reports and history can include short response excerpts.

## Browser extension

1. Open chrome://extensions or edge://extensions.
2. Enable Developer mode, choose Load unpacked, and select browser_extension.
3. Set the target in the app. In Request Review, click Copy browser pairing code.
4. Open DevTools on the target page and select WSA Bridge.
5. Paste the code, use the target page, then click Refresh requests.
6. Select a query, form or JSON request and review its preview.
7. Click Send to desktop, then choose a field and start the check in the app.

The receiver listens on the local computer while paired and accepts requests
for the configured target. Browser headers other than the supported content
type are omitted. The URL and body are transferred as previewed.
Click Disconnect browser to end the connection. Reload the extension after
updating it.

## Command line

```bash
python scan_cli.py https://your-authorized-host.example --crawl-pages 25 --output report.json --fail-on medium
```

Checks headers, cookies, CSP and mixed content. Optional crawling uses a page
limit and a maximum depth of two. Discovered URLs appear in the report.

Exit codes are 0 for completion, 1 when a finding reaches the selected
threshold, and 2 for a command, file or connection error.

## Local practice lab

```bash
python tests/sql_lab.py
```

Set the target to http://127.0.0.1:8765 and select Generic / unknown in SQLi.
Compare these URLs:

- http://127.0.0.1:8765/vulnerable?id=1
- http://127.0.0.1:8765/safe?id=1

The first builds a SQL string. The second uses a parameterized query.
Both accept POST forms with id=1 and JSON with a nested filters.id field.
The lab uses generated data in memory and listens on loopback.
Press Ctrl+C to stop it.

## Tests and current limits

```bash
python -m unittest discover -s tests -v
```

Version 9 passed 31 local tests on Windows, including real SQLite queries
over all three input types, desktop retests, coverage and scope checks.

PostgreSQL and SQL Server timing profiles use simulated response tests.
They still need validation on live database deployments.
Linux support has not been verified.

## Project files

- main.py starts the desktop app.
- scan_cli.py runs command-line checks.
- core contains checks, the SQLi engine and reports.
- gui contains desktop tabs and widgets.
- browser_extension contains the Chrome and Edge extension.
- resources contains the desktop theme.
- tests contains regression tests and the local lab.

## Profile references

- [PostgreSQL delay functions](https://www.postgresql.org/docs/current/functions-datetime.html#FUNCTIONS-DATETIME-DELAY)
- [SQL Server WAITFOR](https://learn.microsoft.com/en-us/sql/t-sql/language-elements/waitfor-transact-sql)
