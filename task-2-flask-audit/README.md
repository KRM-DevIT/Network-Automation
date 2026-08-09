# Task 2 - Flask Network Audit Platform

This local Flask portal accepts multiple Cisco, Huawei, and Juniper
configuration files plus network logs. It builds a normalized SQLite inventory,
runs design checks, links operational risks, and displays the findings in a
searchable dashboard.

## Setup and run

From the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
cd task-2-flask-audit
python app.py
```

Open <http://127.0.0.1:5001>. No environment file is required for the core
application.

## Quick Audit 

1. Open **Upload**.
2. In Configuration files, select every file in `sample-configs/`.
3. In Log files, select every file in `../task-1-log-analyzer/logs/`.
4. Select **Run network audit**.
5. Review the dashboard, filter for R6 or R7, open a device, and export CSV.

The sample intentionally demonstrates:

- R6 missing Loopback0, overlapping subnets, and an OSPF area mismatch.
- R7 duplicate Loopback/IP information, subnet reuse, and a BGP ASN mismatch.
- High and Critical operational events linked by matching hostname.

## Routes

| Route | Purpose |
| --- | --- |
| `/upload` | Upload several configuration and log files |
| `/dashboard` | View and filter the audit summary |
| `/device/<hostname>` | Inspect one device's parsed details |
| `/export` | Download the currently filtered validations as CSV |
| `/login` | Optional environment-configured local login |

The dashboard supports hostname, protocol, validation status, and risk filters.
Charts are HTML/CSS based, so they remain available without internet access.

## Database

The app automatically creates `instance/network_audit.db` with tables for:

- devices and interfaces;
- routing protocols and BGP neighbors;
- ACL/security rules;
- normalized log events;
- validation results.

Each successful upload replaces the previous audit inside one database
transaction. Uploaded files are parsed in memory and are not saved.

## Optional login Page Config

Copy `.env.example` to `.env`, set private local values, and change
`LOGIN_ENABLED` to `true`:

```dotenv
LOGIN_ENABLED=true
AUDIT_USERNAME=reviewer
AUDIT_PASSWORD=choose-a-local-password
SECRET_KEY=choose-a-long-random-value
```

Login is disabled by default so it cannot block the core review. When enabled,
all audit routes require the configured local credentials. Do not commit `.env`.

## Parsing and validation assumptions

- The vendor is detected from `hostname`, `sysname`, or Juniper brace syntax.
- `Loopback0`, `LoopBack0`, and Juniper `lo0` are equivalent.
- An identical subnet on exactly two interfaces is allowed only when both
  descriptions contain `Link to`; this preserves intended transit links.
- OSPF area `0.0.0.0` is normalized to `0`.
- OSPF and BGP inconsistencies are compared with the most common uploaded
  topology value and presented for engineering review.
- Logs use the same event categories and risk thresholds as Task 1.

## Safety and troubleshooting

- Allowed configuration extensions: `.txt`, `.cfg`, `.conf`.
- Allowed log extensions: `.txt`, `.log`.
- Upload size defaults to 8 MB and can be changed with `MAX_UPLOAD_MB`.
- `Select at least one configuration file`: confirm the configuration field is not empty.
- `Unable to detect...syntax`: check that each file contains a supported hostname statement.
- Login startup error: when login is enabled, configure all three required login variables.

