# Task 3 - AI Prompt Web App

This Flask application accepts a prompt and template, calls a deterministic
local mock or the Gemini REST API, displays the result, and stores local
history in SQLite.

## Setup and run

From the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
cd task-3-ai-prompt-app
python app.py
```

Open <http://127.0.0.1:5002>. With no `.env` file or API key, the application
automatically uses mock mode.

## Quick mock-mode review

1. Choose **Network Troubleshooting**.
2. Enter `How should I troubleshoot a BGP neighbor that keeps going down?`.
3. Submit and review the deterministic response.
4. Submit an empty prompt to see server-side validation.
5. Open **History**, search for `BGP`, review usage counters, and export CSV.

## Provider modes

`AI_PROVIDER` accepts:

- `auto`: use Gemini when a key exists; otherwise use mock mode.
- `mock`: always return the deterministic local placeholder.
- `gemini`: require valid Gemini key, model, and API base values.

Mock mode never contacts an external service. Its stable response contains the
selected template, normalized prompt, and a short suggested approach, which
makes the application easy to review without credentials or internet access.

## Optional Gemini mode

Copy `.env.example` to `.env` and add a private API key. In PowerShell:

```powershell
Copy-Item .env.example .env
```

Then edit `.env`:

```dotenv
AI_PROVIDER=gemini
GEMINI_API_KEY=your-private-key
GEMINI_MODEL=gemini-3.6-flash
GEMINI_API_BASE=https://generativelanguage.googleapis.com/v1beta
GEMINI_TIMEOUT_SECONDS=30
MAX_PROMPT_CHARS=4000
PORT=5002
SECRET_KEY=your-random-local-secret
```

The app sends a standard JSON `POST` request to Gemini's `generateContent`
endpoint. It sends the key in the `x-goog-api-key` header, uses the selected
prompt template as the system instruction, and extracts the returned text from
the first response candidate. See Google's official
[Gemini API reference](https://ai.google.dev/api) and
[text-generation guide](https://ai.google.dev/gemini-api/docs/generate-content/text-generation).

The model name is read from `GEMINI_MODEL`; it is not fixed in the Python code.
To change models, edit only `.env` and restart the app. A valid value must
support `generateContent`; the official [models endpoint](https://ai.google.dev/api/models)
documents how available models are listed.

Never commit `.env` or an API key.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `AI_PROVIDER` | `auto`, `mock`, or `gemini` |
| `GEMINI_API_KEY` | Private Gemini key; required only for Gemini mode |
| `GEMINI_MODEL` | Model ID used by `generateContent`; required for Gemini mode |
| `GEMINI_API_BASE` | Gemini REST API base URL |
| `GEMINI_TIMEOUT_SECONDS` | Maximum time to wait for Gemini |
| `MAX_PROMPT_CHARS` | Server-side prompt length limit |
| `PORT` | Local Flask port, normally `5002` |
| `SECRET_KEY` | Private local Flask session-signing value |

## Routes and storage

| Route | Purpose |
| --- | --- |
| `GET /` | Prompt form and response area |
| `POST /ask` | Validate and submit a prompt |
| `GET /history?q=keyword` | Latest local prompt history and search |
| `GET /export` | Download all prompt history as CSV |

`instance/prompt_history.db` is created automatically. Each history row stores
timestamp, prompt, template, provider mode, response, status, and safe provider
error details. Empty and oversized prompts are rejected before storage. Valid
provider failures are stored with `provider_error` status.

## Error handling

- Empty prompt: asks the user to enter a prompt.
- Oversized prompt: shows the configured character limit.
- Missing/rejected Gemini key or model: shows a configuration message without revealing private values.
- Timeout, rate limit, connection, or API errors: shows a short user-friendly message.
- Empty provider response: asks the user to retry.

## Troubleshooting

- App still shows mock mode: confirm `.env` is in this task folder and restart the app.
- Port already in use: change `PORT` in `.env`.
- Request rejected: confirm `GEMINI_MODEL` exactly matches an available model that supports `generateContent`.
- Provider error: switch to `AI_PROVIDER=mock` to verify the rest of the application locally.
