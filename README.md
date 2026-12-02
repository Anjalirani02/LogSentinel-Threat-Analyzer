# 🛡️ Automated Brute-Force & Threat Log Analyzer
<img width="1646" height="885" alt="Screenshot 2026-12-02 151229" src="https://github.com/user-attachments/assets/5b03bc3a-af6d-439c-bcbf-fe27c77563d0" />

A browser-based security dashboard built with **HTML, CSS and JavaScript**. It parses raw server log files, detects brute-force login attacks, highlights the top attacking IP addresses with charts, and generates a downloadable threat report.

## Problem Statement

System administrators generate thousands of server and authentication log lines every day, which makes manual detection of failed-login attacks and suspicious IP addresses nearly impossible. This tool parses the logs automatically and surfaces brute-force attempts and malicious activity.

## Features

- Upload one or more log files (`.log`, `.txt`) or load built-in sample data
- Auto-detects the log format: SSH `auth.log` or Apache/Nginx access logs
- Detects brute-force attacks using a configurable sliding-window rule
- Flags password spraying (one IP trying many usernames)
- Flags likely breaches (a successful login after repeated failures)
- Severity levels: Critical, High, Medium and Low
- Interactive charts: top attacking IPs, failed logins over time, most targeted usernames, activity by hour of day
- Attacker table with drill-down into each IP's events
- Downloadable reports: TXT, CSV, JSON and an IP blocklist
- Light and dark mode
- Runs entirely in the browser; no logs are uploaded anywhere

## Project Structure

```
threat-log-analyzer/
├── index.html   # Page structure
├── style.css    # Styling and light/dark themes
├── script.js    # Parsing, detection, charts and report generation
└── README.md
```

## Getting Started

1. Keep all three files in the same folder.
2. Open `index.html` in any modern browser (Chrome, Edge, Firefox, Safari).
3. Click **Load sample data** to try it, or choose your own log file.

No installation, build step or server is required. An internet connection is needed the first time, because Chart.js is loaded from a CDN (`cdnjs.cloudflare.com`).

## How Detection Works

| Setting | Default | Meaning |
|---|---|---|
| Failed attempts to flag | 5 | Minimum failures from one IP inside the window |
| Time window | 10 min | Length of the sliding window |

For every IP, the tool slides a time window over its failed logins and records the largest burst. If the burst reaches the threshold, the IP is flagged.

| Severity | Condition |
|---|---|
| **Critical** | Flagged IP later logged in successfully (possible compromise) |
| **High** | Burst of at least 3× the threshold |
| **Medium** | Burst reaches the threshold |
| **Low** | Isolated failures below the threshold |

An IP that tries 5 or more different usernames is labelled **Password spraying / user enumeration**; otherwise it is labelled **Brute-force**.

## Supported Log Formats

**SSH / syslog `auth.log`**
```
Dec  2 03:14:07 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2
Dec  2 03:15:01 web01 sshd[1240]: Accepted password for admin from 203.0.113.9 port 51300 ssh2
```
ISO timestamps (`2026-12-02T03:14:07`) are also supported.

**Apache / Nginx combined log** (POST requests to login-style paths such as `/login`, `/wp-login.php`, `/admin`)
```
203.0.113.9 - - [02/Dec/2026:03:14:07 +0000] "POST /wp-login.php HTTP/1.1" 200 512 "-" "curl/8.0"
```
- Status `200`, `401` or `403` is counted as a failed login.
- Status `301` or `302` is counted as a successful login.

> Syslog lines contain no year, so the current year is assumed.

## Report Outputs

| File | Contents |
|---|---|
| `threat_report.txt` | Summary, flagged IPs and recommendations |
| `flagged_ips.csv` | Flagged IPs with severity, counts and times |
| `threat_report.json` | Machine-readable report |
| `blocklist.txt` | One flagged IP per line, ready for firewall rules |

## Tech Stack

- **HTML5** for structure
- **CSS3** for layout (Grid and Flexbox) and theming with CSS variables
- **JavaScript (ES6)** for parsing, detection and the interface
- **Chart.js 4.4.1** for charts

## Possible Improvements

- IP geolocation on a world map
- Reputation lookups against threat-intelligence feeds
- Support for more log types (FTP, RDP, VPN)
- PDF report export
- Live log monitoring

## Disclaimer

This tool is intended for defensive security and log analysis on systems you own or administer. Review flagged IPs before blocking them, since shared or NAT addresses can hide legitimate users.

## License

MIT, free to use and modify.
