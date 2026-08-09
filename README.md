# Network Automation Technical Assessment

This repository contains four small, independent solutions covering Python log
analysis, Flask, SQLite, network configuration parsing, an AI provider
integration, and Ansible basics.

The projects favor clear functions and standard Python modules over complex
framework patterns. Each task has its own README with focused run commands,
inputs, outputs, assumptions, and troubleshooting guidance.

## Repository contents

| Folder | Purpose | Main result |
| --- | --- | --- |
| `task-1-log-analyzer` | Parse router logs and detect operational risks | CSV reports, SQLite database, and charts |
| `task-2-flask-audit` | Audit uploaded router configurations and logs | Searchable dashboard and CSV export |
| `task-3-ai-prompt-app` | Submit prompts in mock or Gemini mode | Response page, SQLite history, and CSV export |
| `task-4-ansible-bonus` | Configure two Linux lab VMs | Inventory and idempotent playbook |

## Quick Start (Please Add venv and install the requirements Before approching in Tasks)

Python 3.10 or later is required. From this repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Then open the README in the task you want to review. The fastest demonstrations
are:

```powershell
cd task-1-log-analyzer
python analyzer.py

cd ..\task-2-flask-audit
python app.py

cd ..\task-3-ai-prompt-app
python app.py
```

Task 2 runs on <http://127.0.0.1:5001> and Task 3 runs on
<http://127.0.0.1:5002>. They can run at the same time.

## Included reviewer evidence

The repository includes deterministic sample results, so the main output
formats can be inspected before running either Flask application:

| Task | Included evidence |
| --- | --- |
| Task 1 | `output/events.csv`, `output/risk_report.csv`, `output/network_events.db`, two PNG charts, and two filtered console examples |
| Task 2 | `output/sample-network-audit-report.csv` containing the supplied seven-device audit |
| Task 3 | `output/sample-prompt-history.csv` containing one successful mock request for each template |
| Task 4 | `expected-output.txt`, clearly labeled as an expected-format example |

The supplied Task 1 data produces 109 normalized events and 35 risk findings:
10 Low, 17 Medium, 6 High, and 2 Critical. The supplied Task 2 audit produces
32 validation rows, including 17 failed checks for the intentionally incorrect
configurations.

## Git history

The `.git` directory is intentionally included. `git-log.txt` is a convenient
plain-text snapshot of the incremental feature history; the live history is
available with:

```powershell
git log --oneline --decorate
```

## Safe configuration

- No API keys, passwords, tokens, or machine-specific absolute paths are stored
  in the repository.
- Copy a task's `.env.example` to `.env` only when its optional configuration is
  needed.
- SQLite databases for the Flask applications are created automatically.
- Task 1's sample database is intentionally included because it is a required
  deliverable.
