# Task 3 - AI Prompt Web App

This Flask application accepts a prompt and template, calls a deterministic
local mock or the OpenAI Responses API, displays the result, and stores local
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

- `auto`: use OpenAI when a key exists; otherwise use mock mode.
- `mock`: always return the deterministic local placeholder.
- `openai`: require a valid `OPENAI_API_KEY`.

Mock mode never contacts an external service. Its stable response contains the
selected template, normalized prompt, and a short suggested approach, which
makes the application easy to review without credentials or internet access.

## Optional OpenAI mode

Copy `.env.example` to `.env` and add a private API key:

```dotenv
AI_PROVIDER=openai
OPENAI_API_KEY=your-private-key
OPENAI_MODEL=gpt-5.6-luna
OPENAI_TIMEOUT_SECONDS=30
MAX_PROMPT_CHARS=4000
PORT=5002
```

The implementation uses the official Python SDK's Responses API pattern:
`client.responses.create(...)` and `response.output_text`. The default model is
configurable so it can be changed for account availability or cost requirements.
See the official [OpenAI SDK documentation](https://developers.openai.com/api/docs/libraries)
and [text generation guide](https://developers.openai.com/api/docs/guides/text).

Never commit `.env` or an API key.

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
- Missing/rejected key: shows a configuration message without revealing a key.
- Timeout, rate limit, connection, or API errors: shows a short user-friendly message.
- Empty provider response: asks the user to retry.

## Troubleshooting

- App still shows mock mode: confirm `.env` is in this task folder and restart the app.
- Port already in use: change `PORT` in `.env`.
- Provider error: switch to `AI_PROVIDER=mock` to verify the rest of the application locally.

