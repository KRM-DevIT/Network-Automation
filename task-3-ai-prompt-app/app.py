"""Flask UI for prompt submission, provider selection, and local history."""

from __future__ import annotations

import csv
import io
import os
import secrets
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, Response, flash, render_template, request

import database
from provider import ProviderError, TEMPLATES, generate_response, selected_mode

BASE_DIR = Path(__file__).resolve().parent


def create_app(test_config: dict | None = None) -> Flask:
    load_dotenv(BASE_DIR / ".env")
    app = Flask(__name__)
    app.config.from_mapping(
        DATABASE=str(BASE_DIR / "instance" / "prompt_history.db"),
        SECRET_KEY=os.getenv("SECRET_KEY") or secrets.token_hex(32),
        AI_PROVIDER=os.getenv("AI_PROVIDER", "auto"),
        GEMINI_API_KEY=os.getenv("GEMINI_API_KEY", ""),
        GEMINI_MODEL=os.getenv("GEMINI_MODEL", ""),
        GEMINI_API_BASE=os.getenv(
            "GEMINI_API_BASE",
            "https://generativelanguage.googleapis.com/v1beta",
        ),
        GEMINI_TIMEOUT_SECONDS=float(os.getenv("GEMINI_TIMEOUT_SECONDS", "30")),
        MAX_PROMPT_CHARS=int(os.getenv("MAX_PROMPT_CHARS", "4000")),
        PORT=int(os.getenv("PORT", "5002")),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if test_config:
        app.config.update(test_config)
    database.initialize(app.config["DATABASE"])

    @app.context_processor
    def shared_values():
        try:
            mode = selected_mode(app.config)
        except ProviderError:
            mode = str(app.config["AI_PROVIDER"])
        return {
            "templates": TEMPLATES,
            "provider_mode": mode,
            "max_prompt_chars": app.config["MAX_PROMPT_CHARS"],
        }

    @app.get("/")
    def index():
        return render_template("index.html", selected_template="general", prompt="")

    @app.post("/ask")
    def ask():
        prompt = request.form.get("prompt", "").strip()
        template = request.form.get("template", "general")
        if not prompt:
            flash("Enter a prompt before submitting.", "error")
            return render_template(
                "index.html", selected_template=template, prompt=""
            ), 400
        if len(prompt) > app.config["MAX_PROMPT_CHARS"]:
            flash(
                f"The prompt is too long. The limit is {app.config['MAX_PROMPT_CHARS']} characters.",
                "error",
            )
            return render_template(
                "index.html", selected_template=template, prompt=prompt
            ), 400
        if template not in TEMPLATES:
            flash("Select one of the available prompt templates.", "error")
            return render_template(
                "index.html", selected_template="general", prompt=prompt
            ), 400

        try:
            result = generate_response(prompt, template, app.config)
            database.add_history(
                app.config["DATABASE"],
                prompt,
                template,
                result["mode"],
                result["text"],
                "success",
            )
            return render_template(
                "index.html",
                selected_template=template,
                prompt=prompt,
                response=result["text"],
                response_mode=result["mode"],
            )
        except ProviderError as exc:
            try:
                mode = selected_mode(app.config)
            except ProviderError:
                mode = str(app.config["AI_PROVIDER"])
            database.add_history(
                app.config["DATABASE"],
                prompt,
                template,
                mode,
                "",
                "provider_error",
                str(exc),
            )
            flash(str(exc), "error")
            return render_template(
                "index.html", selected_template=template, prompt=prompt
            ), 502

    @app.get("/history")
    def history():
        keyword = request.args.get("q", "").strip()
        records = database.search_history(app.config["DATABASE"], keyword)
        counters = database.usage_counts(app.config["DATABASE"])
        return render_template(
            "history.html", records=records, counters=counters, keyword=keyword
        )

    @app.get("/export")
    def export_history():
        stream = io.StringIO(newline="")
        columns = [
            "Timestamp",
            "Prompt",
            "Template",
            "Provider_Mode",
            "Response",
            "Status",
            "Error_Message",
        ]
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        for item in database.all_history(app.config["DATABASE"]):
            writer.writerow(
                {
                    "Timestamp": item["timestamp"],
                    "Prompt": item["prompt"],
                    "Template": item["template"],
                    "Provider_Mode": item["provider_mode"],
                    "Response": item["response"],
                    "Status": item["status"],
                    "Error_Message": item["error_message"],
                }
            )
        return Response(
            stream.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=prompt_history.csv"},
        )

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=app.config["PORT"], debug=False)
