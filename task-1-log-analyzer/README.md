# Task 1 - Advanced Network Log Analyzer

This command-line tool parses router logs, normalizes network events, detects
operational risks, and creates CSV, SQLite, and chart outputs.

## Setup

From the repository root, create and activate a virtual environment, then install
the shared requirements:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Alternatively, install only this task's dependency with
`python -m pip install -r task-1-log-analyzer/requirements.txt`.

## Run

From `task-1-log-analyzer`:

```powershell
python analyzer.py
```

The default input is `logs/` and the default output is `output/`. Both `.log`
and `.txt` files are accepted.

Filters can be combined:

```powershell
python analyzer.py --date 2025-10-17 --device R1
python analyzer.py --severity ERROR --category "SNMP/Security" --risk High
python analyzer.py --risk Critical
```

Use other folders when needed:

```powershell
python analyzer.py --input C:\path\to\logs --output C:\path\to\reports
```

## Generated output

- `output/events.csv`: all normalized parsed events.
- `output/risk_report.csv`: summarized risks with recommendations.
- `output/network_events.db`: SQLite `events` and `risk_summary` tables.
- `output/events_by_device.png`: normalized event totals by router.
- `output/risk_distribution.png`: finding totals by risk level.

Every run rebuilds these files so the output represents only the selected input
folder. CLI filters change the console view, not the full generated reports.

## Risk assumptions

| Event | Rule |
| --- | --- |
| Interface | Down then up within five minutes is Low; two or more in an hour is Medium |
| BGP | Established then down within ten minutes is Medium; more than two downs/day is High |
| CPU | Above 80% is Medium; more than two/hour is High; at least 95% is Critical |
| SNMP | One source failure is Medium; a repeated device/source pair is High |
| Thermal | Recovered is Low with duration; no recovery message is Medium |

The first five tokens of an input line must be date, time, device, severity, and
then the message. Unsupported lines are skipped with a visible warning rather
than stopping the complete analysis.

## Quick database check

With a SQLite client:

```sql
SELECT device, event, risk_level, count
FROM risk_summary
ORDER BY first_seen;
```

## Troubleshooting

- `No .log or .txt files found`: confirm the input folder contains supported files.
- `Input folder does not exist`: verify the path passed to `--input`.
- Chart import errors: activate the virtual environment and reinstall this task's requirements.

