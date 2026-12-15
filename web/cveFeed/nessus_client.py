"""Minimal client for the Nessus Professional web interface API.

Nessus Professional (7 and later) rejects its documented API-key scan endpoints with ``412 API is not available``. The web interface
itself still drives scans through the same REST resources with a session token from ``POST /session`` in ``X-Cookie`` plus a fixed
``X-API-Token`` header value that ``nessus6.js`` sends on every request (``_Utils.getApiToken``). This client follows that flow.
Nothing here logs a password or the session token.
"""
import logging
import time

import requests

logger = logging.getLogger(__name__)

DEFAULT_UI_API_TOKEN = "22a45aba-b71e-45d9-a7e2-147cb7036dc9"
BASIC_NETWORK_TEMPLATE = "731a8e52-3ea6-a291-ec0a-d2ff0619c19d7bd788d6be818b65"
TIMEOUT = 30
TERMINAL_OK = ("completed",)
TERMINAL_FAILED = ("canceled", "cancelled", "aborted", "stopped", "error")
TERMINAL_ALL = TERMINAL_OK + TERMINAL_FAILED


class NessusError(Exception):
    """A Nessus call failed; the message is safe to show to an administrator."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.message = str(message)
        self.status = status


def clean_base_url(value):
    """The base URL without a trailing slash; only http(s) URLs are accepted."""
    from urllib.parse import urlsplit
    url = str(value or "").strip().rstrip("/")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise NessusError("base_url must be an http:// or https:// URL, for example https://nessus.example:8834")
    return url


def _error_message(response):
    """The useful part of a Nessus error response, bounded."""
    try:
        data = response.json()
    except ValueError:
        data = None
    if isinstance(data, dict):
        message = data.get("error") or data.get("message") or data.get("error_msg")
        if isinstance(message, dict):
            message = message.get("message") or message.get("error")
        if message:
            return str(message)[:300]
    return f"Nessus answered HTTP {response.status_code}"[:300]


class NessusClient:
    """Session-based Nessus client. Use ``with NessusClient(...) as client:`` or ``client.close()``."""

    def __init__(self, base_url, username, password, verify_tls=True, ui_api_token=DEFAULT_UI_API_TOKEN, timeout=TIMEOUT):
        if not username or not password:
            raise NessusError("Nessus username and password are required")
        self.base = clean_base_url(base_url)
        self.username = str(username)
        self._password = str(password)
        self.verify = bool(verify_tls)
        self.timeout = timeout
        self.ui_api_token = str(ui_api_token or DEFAULT_UI_API_TOKEN).strip()
        self.session = requests.Session()
        self.session.verify = self.verify
        self._token = ""
        if not self.verify:
            try:
                import urllib3
                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            except Exception:  # noqa: BLE001 - an old urllib3 only prints a warning
                pass
        self._login()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        try:
            self.session.close()
        except Exception:  # noqa: BLE001
            pass
        self._token = ""

    def _headers(self):
        return {"X-Cookie": f"token={self._token}", "X-API-Token": self.ui_api_token, "Content-Type": "application/json"}

    def _raw(self, method, path, body=None, timeout=None, auth=True):
        url = self.base + path
        headers = self._headers() if auth else {"Content-Type": "application/json", "X-API-Token": self.ui_api_token}
        try:
            response = self.session.request(method, url, json=body, headers=headers, timeout=timeout or self.timeout)
        except requests.exceptions.SSLError as exc:
            raise NessusError("TLS verification failed: check the certificate or turn off TLS verification for this Nessus server") from exc
        except requests.exceptions.Timeout as exc:
            raise NessusError("Nessus did not answer in time") from exc
        except requests.exceptions.RequestException as exc:
            raise NessusError(f"Could not reach Nessus: {type(exc).__name__}") from exc
        return response

    def _json(self, method, path, body=None, timeout=None, auth=True, allow=()):
        response = self._raw(method, path, body=body, timeout=timeout, auth=auth)
        if response.status_code not in allow and not 200 <= response.status_code < 300:
            raise NessusError(_error_message(response), response.status_code)
        if response.content and response.headers.get("Content-Type", "").split(";")[0].strip() == "application/json":
            try:
                return response.json()
            except ValueError:
                return {}
        try:
            return response.json() if response.content else {}
        except ValueError:
            return {}

    def _login(self):
        data = self._json("POST", "/session", {"username": self.username, "password": self._password}, auth=False)
        token = data.get("token") if isinstance(data, dict) else None
        if not token:
            raise NessusError("Nessus did not return a session token")
        self._token = str(token)

    # --- connection and license ------------------------------------------------------------------------------------------------

    def server_properties(self):
        data = self._json("GET", "/server/properties")
        license_info = data.get("license") if isinstance(data, dict) else {}
        features = license_info.get("features") if isinstance(license_info, dict) else {}
        return {
            "version": str(data.get("server_version") or data.get("nessus_ui_version") or data.get("server_build") or "")[:80],
            "build": str(data.get("server_build") or "")[:40],
            "license_type": str(license_info.get("type") or "")[:80] if isinstance(license_info, dict) else "",
            "license_name": str(license_info.get("name") or "")[:120] if isinstance(license_info, dict) else "",
            "scan_api": bool(features.get("scan_api")) if isinstance(features, dict) else False,
            "plugin_set": str(data.get("plugin_set") or "")[:40],
        }

    def templates(self):
        data = self._json("GET", "/editor/scan/templates")
        out = []
        for template in (data.get("templates") if isinstance(data, dict) else None) or []:
            if isinstance(template, dict) and template.get("uuid"):
                out.append({"uuid": str(template["uuid"])[:100], "title": str(template.get("title") or "")[:120]})
        return out

    def policies(self):
        """The user-defined scan policies (Nessus > Policies): id, name, the template they are built on and its title."""
        data = self._json("GET", "/policies")
        out = []
        for policy in (data.get("policies") if isinstance(data, dict) else None) or []:
            if not isinstance(policy, dict) or policy.get("id") in (None, "") or not policy.get("template_uuid"):
                continue
            try:
                policy_id = int(policy["id"])
            except (TypeError, ValueError):
                continue
            out.append({"id": policy_id, "name": str(policy.get("name") or "")[:200],
                        "template_uuid": str(policy["template_uuid"])[:100],
                        "description": str(policy.get("description") or "")[:300]})
        return out

    def policy(self, policy_id):
        """The policy with this id, or ``NessusError`` when Nessus no longer has it."""
        for policy in self.policies():
            if policy["id"] == int(policy_id):
                return policy
        raise NessusError(f"the Nessus policy #{int(policy_id)} was not found: choose another one in Administration > Nessus")

    # --- scans -----------------------------------------------------------------------------------------------------------------

    def list_scans(self):
        data = self._json("GET", "/scans")
        scans = data.get("scans") if isinstance(data, dict) else None
        return scans if isinstance(scans, list) else []

    def create_scan(self, name, targets, template_uuid=BASIC_NETWORK_TEMPLATE, folder_id=3, policy_id=None):
        """Create (not launch) a scan of ``targets``. With ``policy_id`` the scan runs with that saved policy (an Advanced Scan
        policy, say): Nessus wants the policy's own template uuid next to it, so it is looked up and ``template_uuid`` is ignored.
        Only the targets given here are scanned; a policy carries no targets."""
        targets = [str(t).strip() for t in targets if str(t).strip()]
        if not targets:
            raise NessusError("a Nessus scan needs at least one target address")
        settings = {
            "name": str(name)[:200],
            "folder_id": int(folder_id) if str(folder_id).isdigit() else 3,
            "text_targets": ",".join(targets),
            "description": "cvENGINE managed scan",
        }
        uuid = template_uuid or BASIC_NETWORK_TEMPLATE
        if policy_id:
            policy = self.policy(policy_id)
            uuid = policy["template_uuid"]
            settings["policy_id"] = policy["id"]
        body = {"uuid": uuid, "settings": settings}
        data = self._json("POST", "/scans", body, timeout=60)
        scan = data.get("scan") if isinstance(data, dict) else None
        if not isinstance(scan, dict) or scan.get("id") in (None, ""):
            raise NessusError("Nessus did not return the new scan's id")
        try:
            scan_id = int(scan["id"])
        except (TypeError, ValueError) as exc:
            raise NessusError("Nessus returned an invalid scan id") from exc
        return {"id": scan_id, "uuid": str(scan.get("uuid") or "")[:100], "name": str(scan.get("name") or name)[:200]}

    def launch_scan(self, scan_id):
        return self._json("POST", f"/scans/{int(scan_id)}/launch", {}, timeout=60)

    def scan_status(self, scan_id):
        data = self._json("GET", f"/scans/{int(scan_id)}")
        info = data.get("info") if isinstance(data, dict) else {}
        info = info if isinstance(info, dict) else {}
        status = str(info.get("status") or "").strip().lower()
        progress = info.get("progress")
        if not isinstance(progress, (int, float)):
            progress = 100 if status in TERMINAL_OK else 0
        hosts = data.get("hosts") if isinstance(data, dict) else []
        return {
            "status": status[:30],
            "progress": max(0, min(100, int(progress))),
            "name": str(info.get("name") or "")[:200],
            "hosts": len(hosts) if isinstance(hosts, list) else 0,
            "scan_end": info.get("scan_end"),
        }

    def stop_scan(self, scan_id):
        return self._json("POST", f"/scans/{int(scan_id)}/stop", {}, timeout=60)

    def delete_scan(self, scan_id):
        response = self._raw("DELETE", f"/scans/{int(scan_id)}", timeout=60)
        if response.status_code not in (200, 204, 404):
            raise NessusError(_error_message(response), response.status_code)
        return True

    def export_nessus(self, scan_id, wait_seconds=180, poll_seconds=1.0):
        """Export a finished scan as Nessus XML (``.nessus``) and return its bytes."""
        data = self._json("POST", f"/scans/{int(scan_id)}/export", {"format": "nessus"}, timeout=60)
        file_id = data.get("file") if isinstance(data, dict) else None
        if isinstance(file_id, bool) or not isinstance(file_id, int):
            raise NessusError("Nessus did not return an export id")
        deadline = time.monotonic() + max(5, int(wait_seconds))
        while True:
            status = self._json("GET", f"/scans/{int(scan_id)}/export/{file_id}/status")
            state = str(status.get("status") or "").lower() if isinstance(status, dict) else ""
            if state == "ready":
                break
            if state in ("error", "failed"):
                raise NessusError("Nessus could not export the scan report")
            if time.monotonic() >= deadline:
                raise NessusError("Nessus report export did not finish in time")
            time.sleep(poll_seconds)
        response = self._raw("GET", f"/scans/{int(scan_id)}/export/{file_id}/download", timeout=120)
        if not 200 <= response.status_code < 300:
            raise NessusError(_error_message(response), response.status_code)
        content = response.content or b""
        if b"<NessusClientData" not in content[:4096]:
            raise NessusError("Nessus returned an unexpected report export")
        return content


def probe(row):
    """Test the saved connection settings and return a small description of the Nessus server, raising ``NessusError`` on failure."""
    with NessusClient(row.base_url, row.username, row.password, verify_tls=row.verify_tls, ui_api_token=row.ui_api_token) as client:
        info = client.server_properties()
        info["templates"] = client.templates()[:100]
        try:
            info["policies"] = [{k: p[k] for k in ("id", "name", "template_uuid")} for p in client.policies()[:200]]
        except NessusError:
            info["policies"] = []
        return info
