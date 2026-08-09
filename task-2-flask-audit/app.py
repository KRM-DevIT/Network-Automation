"""Flask routes for the multi-vendor network audit dashboard."""

from __future__ import annotations

import csv
import hmac
import io
import os
import secrets
from collections import Counter
from pathlib import Path

from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

import database
from parsers import parse_config_files, parse_log_files
from validators import validate_audit

BASE_DIR = Path(__file__).resolve().parent
CONFIG_EXTENSIONS = {".txt", ".cfg", ".conf"}
LOG_EXTENSIONS = {".log", ".txt"}


def _as_bool(value) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def create_app(test_config: dict | None = None) -> Flask:
    load_dotenv(BASE_DIR / ".env")
    app = Flask(__name__)
    app.config.from_mapping(
        DATABASE=str(BASE_DIR / "instance" / "network_audit.db"),
        LOGIN_ENABLED=_as_bool(os.getenv("LOGIN_ENABLED", "false")),
        AUDIT_USERNAME=os.getenv("AUDIT_USERNAME", ""),
        AUDIT_PASSWORD=os.getenv("AUDIT_PASSWORD", ""),
        SECRET_KEY=os.getenv("SECRET_KEY") or secrets.token_hex(32),
        MAX_CONTENT_LENGTH=int(os.getenv("MAX_UPLOAD_MB", "8")) * 1024 * 1024,
        PORT=int(os.getenv("PORT", "5001")),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if test_config:
        app.config.update(test_config)
    app.config["LOGIN_ENABLED"] = _as_bool(app.config["LOGIN_ENABLED"])

    if app.config["LOGIN_ENABLED"]:
        missing = [
            name
            for name in ("AUDIT_USERNAME", "AUDIT_PASSWORD", "SECRET_KEY")
            if not app.config.get(name)
        ]
        if missing:
            raise RuntimeError(
                "Login is enabled, but these settings are missing: " + ", ".join(missing)
            )

    database.initialize(app.config["DATABASE"])

    @app.context_processor
    def shared_template_values():
        return {"login_enabled": app.config["LOGIN_ENABLED"]}

    @app.before_request
    def require_login():
        if not app.config["LOGIN_ENABLED"]:
            return None
        if request.endpoint in {"login", "static"}:
            return None
        if not session.get("authenticated"):
            return redirect(url_for("login", next=request.path))
        return None

    @app.get("/")
    def index():
        destination = "dashboard" if database.has_data(app.config["DATABASE"]) else "upload"
        return redirect(url_for(destination))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if not app.config["LOGIN_ENABLED"]:
            return redirect(url_for("dashboard"))
        if request.method == "POST":
            username_ok = hmac.compare_digest(
                request.form.get("username", ""), app.config["AUDIT_USERNAME"]
            )
            password_ok = hmac.compare_digest(
                request.form.get("password", ""), app.config["AUDIT_PASSWORD"]
            )
            if username_ok and password_ok:
                session.clear()
                session["authenticated"] = True
                next_url = request.args.get("next", "")
                if not next_url.startswith("/") or next_url.startswith("//"):
                    next_url = url_for("dashboard")
                return redirect(next_url)
            flash("The username or password is incorrect.", "error")
        return render_template("login.html")

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/upload", methods=["GET", "POST"])
    def upload():
        if request.method == "GET":
            return render_template("upload.html")

        try:
            config_files = _read_files("config_files", CONFIG_EXTENSIONS, required=True)
            log_files = _read_files("log_files", LOG_EXTENSIONS, required=False)
            devices = parse_config_files(config_files)
            log_events, warnings = parse_log_files(log_files)
            validations = validate_audit(devices, log_events)
            database.replace_audit(
                app.config["DATABASE"], devices, log_events, validations
            )
        except (UnicodeError, ValueError) as exc:
            flash(str(exc), "error")
            return render_template("upload.html"), 400

        flash(
            f"Audit loaded: {len(devices)} device(s), {len(log_events)} log event(s), "
            f"and {len(validations)} validation result(s).",
            "success",
        )
        for warning in warnings[:5]:
            flash(f"Log warning: {warning}", "warning")
        if len(warnings) > 5:
            flash(f"{len(warnings) - 5} additional log warning(s) were omitted.", "warning")
        return redirect(url_for("dashboard"))

    @app.get("/dashboard")
    def dashboard():
        data = database.load_audit(app.config["DATABASE"])
        filtered = _filter_audit(data, request.args)
        view = _build_dashboard_view(filtered)
        return render_template(
            "dashboard.html",
            data=view,
            filters={
                "hostname": request.args.get("hostname", ""),
                "protocol": request.args.get("protocol", ""),
                "status": request.args.get("status", ""),
                "risk": request.args.get("risk", ""),
            },
        )

    @app.get("/device/<hostname>")
    def device_detail(hostname: str):
        data = database.load_audit(app.config["DATABASE"])
        device = next(
            (item for item in data["devices"] if item["hostname"].lower() == hostname.lower()),
            None,
        )
        if device is None:
            abort(404)
        return render_template(
            "device.html",
            device=device,
            interfaces=[item for item in data["interfaces"] if item["hostname"] == device["hostname"]],
            protocols=[item for item in data["protocols"] if item["hostname"] == device["hostname"]],
            neighbors=[item for item in data["neighbors"] if item["hostname"] == device["hostname"]],
            acl_rules=[item for item in data["acl_rules"] if item["hostname"] == device["hostname"]],
            validations=[item for item in data["validations"] if item["hostname"] == device["hostname"]],
            log_events=[item for item in data["log_events"] if item["device"] == device["hostname"]][:25],
        )

    @app.get("/export")
    def export_report():
        data = database.load_audit(app.config["DATABASE"])
        filtered = _filter_audit(data, request.args)
        stream = io.StringIO(newline="")
        columns = ["Hostname", "Rule", "Status", "Severity", "Details"]
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        for item in filtered["validations"]:
            writer.writerow(
                {
                    "Hostname": item["hostname"],
                    "Rule": item["rule"],
                    "Status": item["status"],
                    "Severity": item["severity"],
                    "Details": item["details"],
                }
            )
        return Response(
            stream.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=network_audit_report.csv"},
        )

    @app.errorhandler(413)
    def too_large(_error):
        return render_template(
            "error.html",
            title="Upload too large",
            message="The upload exceeded the configured size limit.",
        ), 413

    @app.errorhandler(404)
    def not_found(_error):
        return render_template(
            "error.html", title="Not found", message="The requested audit page was not found."
        ), 404

    return app


def _read_files(field_name: str, allowed: set[str], required: bool) -> list[tuple[str, str]]:
    selected = [item for item in request.files.getlist(field_name) if item.filename]
    if required and not selected:
        raise ValueError("Select at least one configuration file.")
    result = []
    for item in selected:
        suffix = Path(item.filename).suffix.lower()
        if suffix not in allowed:
            raise ValueError(
                f"Unsupported file '{Path(item.filename).name}'. Allowed: {', '.join(sorted(allowed))}"
            )
        content = item.read().decode("utf-8-sig")
        result.append((Path(item.filename).name, content))
    return result


def _filter_audit(data: dict, filters) -> dict:
    visible = {item["hostname"] for item in data["devices"]}
    hostname = filters.get("hostname", "").strip().lower()
    protocol = filters.get("protocol", "").strip().upper()
    status = filters.get("status", "").strip().title()
    risk = filters.get("risk", "").strip().title()

    if hostname:
        visible &= {item["hostname"] for item in data["devices"] if hostname in item["hostname"].lower()}
    if protocol:
        visible &= {
            item["hostname"]
            for item in data["protocols"]
            if item["name"].upper() == protocol
        }
    if status:
        visible &= {
            item["hostname"]
            for item in data["validations"]
            if item["status"].title() == status
        }
    if risk:
        visible &= {
            item["device"]
            for item in data["log_events"]
            if item["risk_level"].title() == risk
        }

    return {
        "devices": [item for item in data["devices"] if item["hostname"] in visible],
        "interfaces": [item for item in data["interfaces"] if item["hostname"] in visible],
        "protocols": [item for item in data["protocols"] if item["hostname"] in visible],
        "neighbors": [item for item in data["neighbors"] if item["hostname"] in visible],
        "acl_rules": [item for item in data["acl_rules"] if item["hostname"] in visible],
        "validations": [item for item in data["validations"] if item["hostname"] in visible and (not status or item["status"].title() == status)],
        "log_events": [item for item in data["log_events"] if item["device"] in visible and (not risk or item["risk_level"].title() == risk)],
    }


def _build_dashboard_view(data: dict) -> dict:
    protocol_hosts = {}
    for protocol in data["protocols"]:
        protocol_hosts.setdefault(protocol["name"], set()).add(protocol["hostname"])
    protocol_counts = [
        {"label": name, "count": len(hosts)} for name, hosts in sorted(protocol_hosts.items())
    ]
    interface_counts = Counter(item["hostname"] for item in data["interfaces"])
    interface_chart = [
        {"label": item["hostname"], "count": interface_counts[item["hostname"]]}
        for item in data["devices"]
    ]
    high_events = [
        item for item in data["log_events"] if item["risk_level"] in {"High", "Critical"}
    ][:15]
    return {
        **data,
        "device_count": len(data["devices"]),
        "interface_count": len(data["interfaces"]),
        "failure_count": sum(item["status"] == "Fail" for item in data["validations"]),
        "high_event_count": len([item for item in data["log_events"] if item["risk_level"] in {"High", "Critical"}]),
        "high_events": high_events,
        "protocol_counts": protocol_counts,
        "interface_chart": interface_chart,
        "max_protocol": max([item["count"] for item in protocol_counts], default=1),
        "max_interfaces": max([item["count"] for item in interface_chart], default=1),
    }


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=app.config["PORT"], debug=False)

