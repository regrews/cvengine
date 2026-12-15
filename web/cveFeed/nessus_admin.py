"""Administration > Nessus: the App Admin's connection settings and recent on-demand scans.

Superuser only, like the rest of /cve/api/settings (the dispatcher enforces it). The Nessus password is write-only: responses say
whether one is set, never what it is, and an empty value on update keeps the stored one.
"""
import logging

from django.utils import timezone

from cveFeed import nessus_client, nessus_scan

logger = logging.getLogger(__name__)

MAX_RECENT = 40


def _error(status, message):
    from cveFeed.settings_api import SettingsError
    return SettingsError(status, message)


def _settings_dict(row):
    state = row.state if isinstance(row.state, dict) else {}
    return {
        "enabled": row.enabled,
        "base_url": row.base_url,
        "username": row.username,
        "password_set": bool(row.password),
        "verify_tls": row.verify_tls,
        "ui_api_token": row.ui_api_token,
        "template_uuid": row.template_uuid,
        "folder_id": row.folder_id,
        "policy_id": row.policy_id,
        "policy_name": row.policy_name,
        "scan_name_template": row.scan_name_template,
        "max_hours": row.max_hours,
        "state": state,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        "defaults": {
            "ui_api_token": nessus_client.DEFAULT_UI_API_TOKEN,
            "template_uuid": nessus_client.BASIC_NETWORK_TEMPLATE,
            "folder_id": 3,
            "scan_name_template": "cvENGINE - {project}",
            "max_hours": 4,
        },
    }


def _run_dict(run):
    data = nessus_scan.serialize_run(run)
    data["project_name"] = run.project.name if run.project_id else ""
    return data


def _recent_runs():
    from cveFeed.models import NessusRun
    return [_run_dict(run) for run in NessusRun.objects.select_related("project", "requested_by").order_by("-id")[:MAX_RECENT]]


def nessus_get(request):
    row = nessus_scan.settings()
    return {
        "settings": _settings_dict(row),
        "running": any(r["status"] in ("queued", "running") for r in _recent_runs()),
        "runs": _recent_runs(),
    }


def _bool(data, key, current):
    if key not in data:
        return current
    value = data[key]
    if not isinstance(value, bool):
        raise _error(400, f"{key} must be true or false")
    return value


def _int(data, key, current, low, high):
    if key not in data or data[key] in (None, ""):
        return current
    try:
        value = int(data[key])
    except (TypeError, ValueError) as exc:
        raise _error(400, f"{key} must be a whole number") from exc
    if isinstance(data[key], bool) or value < low or value > high:
        raise _error(400, f"{key} must be between {low} and {high}")
    return value


def _text(data, key, current, max_len, secret=False):
    if key not in data:
        return current
    value = data[key]
    if value is None:
        return current
    value = str(value).strip()
    if secret and value == "":
        return current
    if len(value) > max_len:
        raise _error(400, f"{key} is too long")
    return value


def nessus_put(request):
    from cveFeed.admin_api import audit
    from cveFeed.models import NessusSettings
    from cveFeed.settings_api import _body
    data = _body(request)
    row = NessusSettings.current()
    was = row.enabled
    if "base_url" in data:
        value = str(data.get("base_url") or "").strip()
        if value:
            try:
                value = nessus_client.clean_base_url(value)
            except nessus_client.NessusError as exc:
                raise _error(400, exc.message) from exc
        if len(value) > 300:
            raise _error(400, "base_url is too long")
        row.base_url = value
    row.username = _text(data, "username", row.username, 128)
    row.password = _text(data, "password", row.password, 500, secret=True)
    row.verify_tls = _bool(data, "verify_tls", row.verify_tls)
    token = _text(data, "ui_api_token", row.ui_api_token, 128)
    if not token:
        token = nessus_client.DEFAULT_UI_API_TOKEN
    row.ui_api_token = token
    row.template_uuid = _text(data, "template_uuid", row.template_uuid, 100) or nessus_client.BASIC_NETWORK_TEMPLATE
    row.folder_id = _int(data, "folder_id", row.folder_id, 1, 2_147_483_647)
    if "policy_id" in data:
        if data["policy_id"] in (None, "", 0):
            row.policy_id, row.policy_name = None, ""
        else:
            row.policy_id = _int(data, "policy_id", row.policy_id, 1, 2_147_483_647)
            row.policy_name = _text(data, "policy_name", "", 200)
    row.scan_name_template = _text(data, "scan_name_template", row.scan_name_template, 120) or "cvENGINE - {project}"
    row.max_hours = _int(data, "max_hours", row.max_hours, 1, 24)
    row.enabled = _bool(data, "enabled", row.enabled)
    if row.enabled and not (row.base_url and row.username and row.password):
        raise _error(400, "set the Nessus URL, username and password before switching the integration on")
    row.updated_by = request.user
    row.save()
    audit(request.user, "nessus.enable" if row.enabled and not was else "nessus.disable" if was and not row.enabled else "nessus.update",
          "nessus", enabled=row.enabled, base_url=row.base_url)
    return nessus_get(request)


def nessus_test(request):
    """Test the saved connection and remember the result in ``NessusSettings.state``."""
    from cveFeed.admin_api import audit
    from cveFeed.models import NessusSettings
    row = NessusSettings.current()
    state = {"checked_at": timezone.now().isoformat(), "ok": False}
    try:
        info = nessus_client.probe(row)
        state.update({"ok": True, "version": info.get("version", ""), "build": info.get("build", ""),
                      "license_type": info.get("license_type", ""), "license_name": info.get("license_name", ""),
                      "scan_api": info.get("scan_api", False), "templates": info.get("templates", []),
                      "template_found": any(t.get("uuid") == row.template_uuid for t in info.get("templates", [])),
                      "policies": info.get("policies", [])})
        if row.policy_id:
            match = next((p for p in state["policies"] if p.get("id") == row.policy_id), None)
            state["policy_found"] = match is not None
            if match and match.get("name") and match["name"] != row.policy_name:
                row.policy_name = match["name"][:200]
        error = ""
    except nessus_client.NessusError as exc:
        error = exc.message
        state["error"] = error
    except Exception as exc:  # noqa: BLE001
        error = f"connection test failed ({type(exc).__name__})"
        state["error"] = error
    row.state = state
    row.save(update_fields=["state", "policy_name", "updated_at"])
    audit(request.user, "nessus.test", "nessus", ok=state.get("ok", False), error=error)
    return {"ok": state.get("ok", False), "error": error, "state": state, "settings": _settings_dict(row)}


def run_stop(request, run_id):
    from cveFeed.admin_api import audit
    from cveFeed.models import NessusRun
    run = NessusRun.objects.select_related("project", "requested_by").filter(pk=int(run_id)).first()
    if run is None:
        raise _error(404, "Nessus run not found")
    data = nessus_scan.stop_run(run, actor=request.user)
    audit(request.user, "nessus.run.stop", run.scan_name or f"run {run.pk}", project=run.project.slug, run=run.pk)
    return {"run": data, **nessus_get(request)}
