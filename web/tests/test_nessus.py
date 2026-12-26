"""The on-demand Nessus Professional integration: the UI-session client (X-Cookie token + X-API-Token), the .nessus parser,
the import into findings/CVE matches, the one-at-a-time tick, the settings API and the queue wiring."""
import json
from html import escape as _html_escape
from unittest import mock

from django.contrib.auth.models import User
from django.test import SimpleTestCase, TestCase
from django.utils import timezone

from cveFeed import nessus_client, nessus_scan
from cveFeed.models import CVEEntry, CVEMatch, NessusRun, NessusSettings, ProbeObservation
from dashboard.models import AuditLog, Org, OrgMembership
from startScan.models import Vulnerability
from tests.test_route_auth import RouteFixture
from tests.test_settings import send
from tests.test_tenancy import client_for


def _esc(value):
    return _html_escape(str(value), quote=True)


def xml_report(host, items):
    """A minimal .nessus document with the ReportItem shape Nessus 10 writes (attributes for the plugin identity, children for the rest)."""
    parts = ['<?xml version="1.0" encoding="UTF-8"?>', "<NessusClientData_v2>", f'<Report name="cvengine"><ReportHost name="{_esc(host)}">']
    for item in items:
        attributes = (f'port="{_esc(item.get("port", 443))}" svc_name="{_esc(item.get("svc", "https"))}" protocol="{_esc(item.get("protocol", "tcp"))}" '
                      f'severity="{_esc(item.get("severity", 3))}" pluginID="{_esc(item.get("plugin_id", "100001"))}" '
                      f'pluginName="{_esc(item.get("name", "Test plugin"))}" pluginFamily="{_esc(item.get("family", "General"))}"')
        parts.append(f"<ReportItem {attributes}>")
        for tag in ("plugin_type", "cve", "cvss3_base_score", "cvss3_vector", "cvss_base_score", "cvss_vector", "synopsis", "description",
                    "solution", "plugin_output", "see_also", "xref", "cpe", "exploit_available", "risk_factor"):
            value = item.get(tag)
            if value is None:
                continue
            for one in (value if isinstance(value, list) else [value]):
                parts.append(f"<{tag}>{_esc(one)}</{tag}>")
        parts.append("</ReportItem>")
    parts += ["</ReportHost></Report>", "</NessusClientData_v2>"]
    return "\n".join(parts).encode()


HARD_ITEM = {"port": 443, "protocol": "tcp", "plugin_id": "100001", "name": "Apache < 2.4.51 Path Traversal", "family": "Web Servers",
             "severity": 3, "plugin_type": "remote", "cve": "CVE-2021-41773", "cvss3_base_score": "7.5",
             "cvss3_vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "synopsis": "The remote web server is affected.",
             "description": "The version of Apache installed on the remote host is affected by a path traversal flaw.",
             "solution": "Update Apache to 2.4.51 or later.", "plugin_output": "Installed version: 2.4.49\nPath traversal confirmed.",
             "see_also": "https://httpd.apache.org/security/\nnot a url", "risk_factor": "High"}
SOFT_ITEM = {"port": 22, "protocol": "tcp", "plugin_id": "100002", "name": "OpenSSH version check", "family": "Service detection",
             "severity": 2, "plugin_type": "remote", "cve": "CVE-2019-0001", "cvss3_base_score": "5.3",
             "synopsis": "An old OpenSSH is running.", "description": "Nessus has not tested for this issue but has instead relied only on the "
             "application's self-reported version number.", "solution": "Upgrade OpenSSH.", "plugin_output": "Installed version: 7.2", "risk_factor": "Medium"}
INFO_ITEM = {"port": 80, "plugin_id": "100003", "name": "HTTP Server Type and Version", "severity": 0, "plugin_type": "remote",
             "plugin_output": "Server: nginx"}
PLAIN_ITEM = {"port": 443, "plugin_id": "100004", "name": "TLS weak cipher suites", "family": "SSL and TLS", "severity": 2, "plugin_type": "remote",
              "synopsis": "The service accepts weak ciphers.", "description": "The remote TLS service accepts a weak cipher suite.",
              "solution": "Disable the weak cipher suites.", "plugin_output": "TLS_RSA_WITH_3DES_EDE_CBC_SHA accepted"}


class FakeResponse:
    def __init__(self, status=200, payload=None, content=None, ctype="application/json"):
        self.status_code = status
        self._payload = payload
        self.content = content if content is not None else (json.dumps(payload).encode() if payload is not None else b"")
        self.headers = {"Content-Type": ctype}

    def json(self):
        if self._payload is not None:
            return self._payload
        return json.loads(self.content.decode())


class ClientTests(SimpleTestCase):
    def test_login_sends_the_ui_token_and_uses_both_headers_afterwards(self):
        calls = []

        def fake_request(method, url, json=None, headers=None, timeout=None):
            calls.append((method, url, json, headers))
            if url.endswith("/session"):
                return FakeResponse(200, {"token": "abc123"})
            if url.endswith("/server/properties"):
                return FakeResponse(200, {"server_version": "10.12.1", "server_build": "20018", "license": {"type": "professional", "name": "Nessus Professional", "features": {"scan_api": False}}})
            if url.endswith("/scans") and method == "POST":
                return FakeResponse(200, {"scan": {"id": 41, "uuid": "u-41", "name": "cvENGINE - P"}})
            if url.endswith("/scans/41/export") and method == "POST":
                return FakeResponse(200, {"file": 379438558, "token": "not-an-int"})
            if url.endswith("/export/379438558/status"):
                return FakeResponse(200, {"status": "ready"})
            if url.endswith("/export/379438558/download"):
                return FakeResponse(200, content=b'<?xml version="1.0"?><NessusClientData_v2></NessusClientData_v2>', ctype="application/xml")
            return FakeResponse(200, {})

        with mock.patch.object(nessus_client.requests.Session, "request", side_effect=fake_request):
            with nessus_client.NessusClient("https://nessus.test:8834/", "gork", "pw", verify_tls=False) as client:
                info = client.server_properties()
                self.assertEqual((info["version"], info["license_type"], info["scan_api"]), ("10.12.1", "professional", False))
                created = client.create_scan("cvENGINE - P", ["93.184.216.5"], template_uuid=nessus_client.BASIC_NETWORK_TEMPLATE, folder_id=3)
                self.assertEqual((created["id"], created["uuid"]), (41, "u-41"))
                xml = client.export_nessus(41, wait_seconds=10, poll_seconds=0)
                self.assertTrue(xml.startswith(b"<?xml"))
        self.assertEqual(calls[0][0:2], ("POST", "https://nessus.test:8834/session"))
        self.assertEqual(calls[0][3]["X-API-Token"], nessus_client.DEFAULT_UI_API_TOKEN)
        self.assertNotIn("X-Cookie", calls[0][3])
        self.assertEqual(calls[1][3]["X-Cookie"], "token=abc123")
        self.assertEqual(calls[1][3]["X-API-Token"], nessus_client.DEFAULT_UI_API_TOKEN)
        create_call = next(c for c in calls if c[0] == "POST" and c[1].endswith("/scans"))
        self.assertEqual(create_call[2]["settings"]["text_targets"], "93.184.216.5")
        export_calls = [c for c in calls if "/export" in c[1] and ("status" in c[1] or "download" in c[1])]
        self.assertEqual(len(export_calls), 2)
        self.assertTrue(all("379438558" in c[1] for c in export_calls))  # the integer file id, never the string token

    def test_errors_are_plain_and_never_include_credentials(self):
        with mock.patch.object(nessus_client.requests.Session, "request", return_value=FakeResponse(412, {"error": "API is not available"})):
            with self.assertRaises(nessus_client.NessusError) as caught:
                nessus_client.NessusClient("https://nessus.test:8834", "gork", "super-secret", verify_tls=True)
            self.assertTrue(caught.exception.message.startswith("API is not available"))
            self.assertIn("X-API-Token", caught.exception.message)  # nessus6.js had no token either: say what to check
            self.assertNotIn("super-secret", str(caught.exception))

    NEW_TOKEN = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
    SCRIPT = ('var x=1;function a(){e(this,a),this.dev=!1}return g(a,[{key:"getApiToken",value:function(){return"%s"}},'
              '{key:"getApiHeaders",value:function(){return{}}}])' % NEW_TOKEN.upper())

    def _stale_nessus(self, calls, cut_off=False):
        import requests

        def fake_request(method, url, json=None, headers=None, timeout=None):
            calls.append((method, url, dict(headers or {})))
            if url.endswith("/nessus6.js"):
                return FakeResponse(200, content=self.SCRIPT.encode(), ctype="application/javascript")
            if url.endswith("/session"):
                return FakeResponse(200, {"token": "abc123"})
            if (headers or {}).get("X-API-Token") != self.NEW_TOKEN and method == "POST":
                if cut_off:
                    raise requests.exceptions.ChunkedEncodingError("Connection broken: IncompleteRead")
                return FakeResponse(412, {"error": "API is not available"})
            if url.endswith("/scans") and method == "POST":
                return FakeResponse(200, {"scan": {"id": 7, "uuid": "u-7", "name": "n"}})
            return FakeResponse(200, {})
        return fake_request

    def test_a_stale_ui_token_is_read_again_from_nessus6_js_and_the_request_retried_once(self):
        for cut_off in (False, True):
            calls, saved = [], []
            with mock.patch.object(nessus_client.requests.Session, "request", side_effect=self._stale_nessus(calls, cut_off)):
                with nessus_client.NessusClient("https://nessus.test:8834", "gork", "pw", on_ui_token_change=saved.append) as client:
                    created = client.create_scan("n", ["93.184.216.5"])
                    client.launch_scan(7)
            self.assertEqual(created["id"], 7)
            self.assertEqual(saved, [self.NEW_TOKEN])
            self.assertEqual(client.ui_api_token, self.NEW_TOKEN)
            self.assertEqual(sum(1 for c in calls if c[1].endswith("/nessus6.js")), 1)
            script_call = next(c for c in calls if c[1].endswith("/nessus6.js"))
            self.assertNotIn("X-Cookie", script_call[2])  # the page script is fetched without the session
            self.assertEqual(calls[-1][2]["X-API-Token"], self.NEW_TOKEN)  # later calls use the new value

    def test_when_nessus6_js_has_the_same_token_the_412_is_reported_once_and_not_retried(self):
        calls = []

        def fake_request(method, url, json=None, headers=None, timeout=None):
            calls.append(url)
            if url.endswith("/nessus6.js"):
                return FakeResponse(200, content=('key:"getApiToken",value:function(){return"%s"}' % nessus_client.DEFAULT_UI_API_TOKEN).encode(),
                                    ctype="application/javascript")
            if url.endswith("/session"):
                return FakeResponse(200, {"token": "abc123"})
            return FakeResponse(412, {"error": "API is not available"})

        with mock.patch.object(nessus_client.requests.Session, "request", side_effect=fake_request):
            with nessus_client.NessusClient("https://nessus.test:8834", "gork", "pw") as client:
                with self.assertRaises(nessus_client.NessusError) as caught:
                    client.create_scan("n", ["93.184.216.5"])
                with self.assertRaises(nessus_client.NessusError):
                    client.launch_scan(7)
        self.assertEqual(caught.exception.message, "API is not available")
        self.assertEqual(sum(1 for u in calls if u.endswith("/nessus6.js")), 1)
        self.assertEqual(sum(1 for u in calls if u.endswith("/scans")), 1)

    def test_ui_token_from_script(self):
        self.assertEqual(nessus_client.ui_token_from_script(self.SCRIPT), self.NEW_TOKEN)
        self.assertEqual(nessus_client.ui_token_from_script('getApiToken(){return "%s"}' % self.NEW_TOKEN), self.NEW_TOKEN)
        self.assertIsNone(nessus_client.ui_token_from_script("no token here"))
        self.assertIsNone(nessus_client.ui_token_from_script(None))


    def test_a_chosen_policy_scans_with_its_own_template_and_only_the_given_targets(self):
        calls = []
        advanced = "ad629e16-03b6-8c1d-cef6-ef8c9dd3c658d24bd260ef5f9e66"

        def fake_request(method, url, json=None, headers=None, timeout=None):
            calls.append((method, url, json))
            if url.endswith("/session"):
                return FakeResponse(200, {"token": "abc123"})
            if url.endswith("/policies"):
                return FakeResponse(200, {"policies": [{"id": 5, "name": "cw_internet", "template_uuid": advanced, "description": "d"},
                                                       {"id": "x", "name": "broken", "template_uuid": advanced},
                                                       {"id": 6, "name": "no template"}]})
            if url.endswith("/scans") and method == "POST":
                return FakeResponse(200, {"scan": {"id": 42, "uuid": "u-42", "name": "n"}})
            return FakeResponse(200, {})

        with mock.patch.object(nessus_client.requests.Session, "request", side_effect=fake_request):
            with nessus_client.NessusClient("https://nessus.test:8834", "gork", "pw", verify_tls=False) as client:
                self.assertEqual([p["id"] for p in client.policies()], [5])
                client.create_scan("n", ["93.184.216.5"], template_uuid=nessus_client.BASIC_NETWORK_TEMPLATE, policy_id=5)
                with self.assertRaises(nessus_client.NessusError) as caught:
                    client.create_scan("n", ["93.184.216.5"], policy_id=99)
                self.assertIn("#99 was not found", caught.exception.message)
        creates = [c for c in calls if c[0] == "POST" and c[1].endswith("/scans")]
        self.assertEqual(len(creates), 1)  # the missing policy never creates a scan
        body = creates[0][2]
        self.assertEqual((body["uuid"], body["settings"]["policy_id"], body["settings"]["text_targets"]), (advanced, 5, "93.184.216.5"))

    def test_without_a_policy_the_template_is_used(self):
        calls = []

        def fake_request(method, url, json=None, headers=None, timeout=None):
            calls.append((method, url, json))
            if url.endswith("/session"):
                return FakeResponse(200, {"token": "abc123"})
            return FakeResponse(200, {"scan": {"id": 43, "uuid": "u-43", "name": "n"}})

        with mock.patch.object(nessus_client.requests.Session, "request", side_effect=fake_request):
            with nessus_client.NessusClient("https://nessus.test:8834", "gork", "pw", verify_tls=False) as client:
                client.create_scan("n", ["93.184.216.5"], template_uuid=nessus_client.BASIC_NETWORK_TEMPLATE)
        self.assertFalse(any(c[1].endswith("/policies") for c in calls))
        body = next(c[2] for c in calls if c[1].endswith("/scans"))
        self.assertEqual(body["uuid"], nessus_client.BASIC_NETWORK_TEMPLATE)
        self.assertNotIn("policy_id", body["settings"])


class ParserTests(SimpleTestCase):
    def test_parses_attributes_and_fields_and_skips_info(self):
        parsed = nessus_scan.parse_report(xml_report("93.184.216.5", [HARD_ITEM, SOFT_ITEM, INFO_ITEM]))
        items = parsed["93.184.216.5"]
        self.assertEqual([i["plugin_id"] for i in items], ["100001", "100002"])
        hard, soft = items
        self.assertEqual((hard["port"], hard["protocol"], hard["severity"], hard["cvss_score"], hard["cves"]), (443, "tcp", 3, 7.5, ["CVE-2021-41773"]))
        self.assertTrue(hard["hard"])
        self.assertEqual(hard["see_also"], ["https://httpd.apache.org/security/"])
        self.assertFalse(soft["hard"])  # "has not tested for this issue" is a version read, not hard evidence
        self.assertEqual(soft["plugin_type"], "remote")

    def test_refuses_doctype_and_nonsense(self):
        for payload in (b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><NessusClientData_v2/>', b"<other/>", b"not xml", b""):
            with self.assertRaises(ValueError):
                nessus_scan.parse_report(payload)


class Fixture(RouteFixture):
    def setUp(self):
        super().setUp()
        self.scan_obj = self.scan(names=("www.rt.test",), ip="93.184.216.5")
        self.sub = self.scan_obj.subdomain_set.get(name="www.rt.test")
        self.cve = CVEEntry.objects.create(cve_id="CVE-2021-41773", title="Apache path traversal", published_at=timezone.now(), cvss=7.5)
        self.cve2 = CVEEntry.objects.create(cve_id="CVE-2019-0001", title="Old thing", published_at=timezone.now(), cvss=5.3)
        NessusSettings.objects.all().delete()
        self.settings = NessusSettings.current()
        self.settings.enabled = True
        self.settings.base_url = "https://nessus.test:8834"
        self.settings.username = "gork"
        self.settings.password = "secret"
        self.settings.save()
        self.root = User.objects.create_superuser("nroot", "n@x.io", "x")
        self.admin = User.objects.create_user("nadmin", password="x")
        org = Org.objects.create(name="N", slug="n")
        OrgMembership.objects.create(user=self.admin, org=org, role="admin")


class FakeClient:
    def __init__(self, status=None, xml=b""):
        self.status = status or {"status": "completed", "progress": 100, "name": "cvENGINE - P", "hosts": 1, "scan_end": 1}
        self.xml = xml
        self.created = []
        self.launched = []
        self.deleted = []
        self.stopped = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def close(self):
        pass

    def create_scan(self, name, targets, template_uuid=None, folder_id=None, policy_id=None):
        self.created.append((name, list(targets), template_uuid, folder_id))
        self.policy_ids = getattr(self, "policy_ids", []) + [policy_id]
        return {"id": 44, "uuid": "u-44", "name": name}

    def launch_scan(self, scan_id):
        self.launched.append(scan_id)
        return {}

    def scan_status(self, scan_id):
        return self.status

    def export_nessus(self, scan_id, **kw):
        return self.xml

    def stop_scan(self, scan_id):
        self.stopped.append(scan_id)
        return {}

    def delete_scan(self, scan_id):
        self.deleted.append(scan_id)
        return True


class RequestAndTickTests(Fixture, TestCase):
    def test_request_queues_one_run_for_the_host_and_enqueues_the_tick(self):
        with mock.patch("cveFeed.tasks.nessus_tick.apply_async") as queued:
            run, created = nessus_scan.request_scan(self.project, self.sub, user=self.root)
        self.assertTrue(created)
        self.assertEqual((run.status, run.hosts, run.requested_by_id), ("queued", {"93.184.216.5": "www.rt.test"}, self.root.pk))
        self.assertEqual(queued.call_args.kwargs.get("queue"), nessus_scan.QUEUE)
        again, created_again = nessus_scan.request_scan(self.project, self.sub, user=self.root)
        self.assertFalse(created_again)
        self.assertEqual(again.pk, run.pk)  # one active run per host

    def test_switched_off_or_excluded_hosts_are_refused(self):
        self.settings.enabled = False
        self.settings.save()
        with self.assertRaises(nessus_scan.NessusError) as caught:
            nessus_scan.request_scan(self.project, self.sub, user=self.root)
        self.assertIn("not switched on", caught.exception.message)
        self.settings.enabled = True
        self.settings.save()
        from cveFeed.models import HostExclusion
        HostExclusion.objects.create(org=self.project.org, host="www.rt.test", include_subdomains=False)
        with self.assertRaises(nessus_scan.NessusError) as caught:
            nessus_scan.request_scan(self.project, self.sub, user=self.root)
        self.assertIn("excluded", caught.exception.message)

    def test_a_shared_cdn_host_is_refused(self):
        self.sub.is_cdn = True
        self.sub.save(update_fields=["is_cdn"])
        with self.assertRaises(nessus_scan.NessusError) as caught:
            nessus_scan.request_scan(self.project, self.sub, user=self.root)
        self.assertIn("not the project's to test", caught.exception.message)

    def test_tick_creates_launches_and_then_imports_the_report(self):
        run, _ = nessus_scan.request_scan(self.project, self.sub, user=self.root)
        starter = FakeClient(status={"status": "running", "progress": 0, "name": "x", "hosts": 0, "scan_end": None})
        with mock.patch.object(nessus_scan, "_client", return_value=starter):
            out = nessus_scan.tick()
        self.assertEqual(out["started"], run.pk)
        run.refresh_from_db()
        self.assertEqual((run.status, run.nessus_scan_id, run.nessus_scan_uuid, run.nessus_status), ("running", 44, "u-44", "running"))
        self.assertEqual(starter.created[0][1], ["93.184.216.5"])
        self.assertEqual(starter.policy_ids, [None])
        self.assertEqual(starter.launched, [44])
        self.assertEqual(starter.deleted, [])  # never deleted while it is still running
        # a poll while still running must not delete the scan either
        with mock.patch.object(nessus_scan, "_client", return_value=starter):
            nessus_scan.tick()
        self.assertEqual(starter.deleted, [])
        done = FakeClient(xml=xml_report("93.184.216.5", [HARD_ITEM, SOFT_ITEM, INFO_ITEM, PLAIN_ITEM]))
        with mock.patch.object(nessus_scan, "_client", return_value=done):
            out = nessus_scan.tick()
        self.assertEqual(out["status"], "done")
        run.refresh_from_db()
        self.assertEqual(run.status, "done")
        self.assertEqual((run.summary["hosts_scanned"], run.summary["findings"], run.summary["evidence"]), (1, 3, 2))
        self.assertEqual(done.deleted, [44])
        www = self.sub
        hard = Vulnerability.objects.get(subdomain=www, source="nessus", template_id="nessus:100001")
        self.assertEqual((hard.severity, hard.cvss_score, hard.type, hard.http_url), (3, 7.5, "nessus", "www.rt.test:443"))
        self.assertEqual(hard.name, "Nessus: Apache < 2.4.51 Path Traversal")
        self.assertEqual(list(hard.cve_ids.values_list("name", flat=True)), ["CVE-2021-41773"])
        self.assertIn("nessus-confirmed", set(hard.tags.values_list("name", flat=True)))
        plain = Vulnerability.objects.get(template_id="nessus:100004")
        self.assertFalse(plain.cve_ids.exists())
        self.assertTrue(plain.open_status)
        match = CVEMatch.objects.get(cve_entry=self.cve, source="nessus")
        self.assertEqual((match.template_result, match.template_id, match.version_in_range, match.confidence), ("vulnerable", "nessus:100001", True, 0.95))
        self.assertEqual((match.evidence["plugin_id"], match.evidence["port"], match.evidence["confirmed"]), ("100001", "443/tcp", True))
        soft = CVEMatch.objects.get(cve_entry=self.cve2, source="nessus")
        self.assertEqual((soft.template_result, soft.version_in_range), ("", None))
        self.assertLess(soft.confidence, 0.95)
        self.assertEqual(ProbeObservation.objects.filter(probe="nessus", kind="nessus", outcome="found").count(), 3)

    def _run_scan(self, xml, partial=False):
        run, _ = nessus_scan.request_scan(self.project, self.sub, user=self.root)
        starter = FakeClient(status={"status": "running", "progress": 0, "name": "x", "hosts": 0, "scan_end": None})
        with mock.patch.object(nessus_scan, "_client", return_value=starter):
            nessus_scan.tick()
        if partial:
            summary = nessus_scan.import_report(run, xml, partial=True)
            nessus_scan.finish(run, "done", summary=summary)
            return run
        done = FakeClient(xml=xml)
        with mock.patch.object(nessus_scan, "_client", return_value=done):
            nessus_scan.tick()
        return run

    def test_a_complete_report_resolves_a_finding_it_no_longer_reports_and_a_partial_one_does_not(self):
        self._run_scan(xml_report("93.184.216.5", [HARD_ITEM]))
        self.assertTrue(Vulnerability.objects.get(template_id="nessus:100001").open_status)
        # a partial scan omits it: nothing closes
        self._run_scan(xml_report("93.184.216.5", [SOFT_ITEM]), partial=True)
        self.assertTrue(Vulnerability.objects.get(template_id="nessus:100001").open_status)
        # a complete scan omits it: the finding closes and the match is marked no_match
        self._run_scan(xml_report("93.184.216.5", [SOFT_ITEM]))
        self.assertFalse(Vulnerability.objects.get(template_id="nessus:100001").open_status)
        self.assertEqual(CVEMatch.objects.get(cve_entry=self.cve, source="nessus").template_result, "no_match")

    def test_a_failed_nessus_scan_marks_the_run_failed_and_closes_nothing(self):
        run, _ = nessus_scan.request_scan(self.project, self.sub, user=self.root)
        starter = FakeClient(status={"status": "running", "progress": 0, "name": "x", "hosts": 0, "scan_end": None})
        with mock.patch.object(nessus_scan, "_client", return_value=starter):
            nessus_scan.tick()
        failed = FakeClient(status={"status": "canceled", "progress": 0, "name": "x", "hosts": 0, "scan_end": 1})
        with mock.patch.object(nessus_scan, "_client", return_value=failed):
            nessus_scan.tick()
        run.refresh_from_db()
        self.assertEqual(run.status, "failed")
        self.assertIn("canceled", run.error)
        self.assertEqual(failed.deleted, [44])

    def test_a_paused_platform_stops_the_running_scan(self):
        from cveFeed.models import ScanControl
        run, _ = nessus_scan.request_scan(self.project, self.sub, user=self.root)
        starter = FakeClient(status={"status": "running", "progress": 0, "name": "x", "hosts": 0, "scan_end": None})
        with mock.patch.object(nessus_scan, "_client", return_value=starter):
            nessus_scan.tick()
        ScanControl.objects.update_or_create(pk=1, defaults={"paused": True})
        with mock.patch.object(nessus_scan, "_client", return_value=starter):
            nessus_scan.tick()
        run.refresh_from_db()
        self.assertEqual((run.status, starter.stopped), ("stopped", [44]))

    def test_latest_for_host_and_stop(self):
        run, _ = nessus_scan.request_scan(self.project, self.sub, user=self.root)
        self.assertEqual(nessus_scan.latest_for_host(self.project, "www.rt.test").pk, run.pk)
        self.assertIsNone(nessus_scan.latest_for_host(self.project, "other.rt.test"))
        out = nessus_scan.stop_run(run)
        self.assertEqual(out["status"], "stopped")
        self.assertEqual(nessus_scan.latest_for_host(self.project, "www.rt.test").status, "stopped")


def _mark_partial(run, xml):
    return nessus_scan.import_report(run, xml, partial=True)


class SettingsAndApiTests(Fixture, TestCase):
    def setUp(self):
        super().setUp()
        self.c = client_for(self.root)

    def test_superuser_only_and_password_is_write_only(self):
        for method, path, body in (("GET", "nessus", None), ("PUT", "nessus", {}), ("POST", "nessus/test", {})):
            self.assertEqual(send(client_for(self.admin), method, path, body)[0], 403, path)
        status, data = send(self.c, "PUT", "nessus", {"base_url": "https://nessus.test:8834/", "username": "gork", "password": "new-secret-pw",
                                                      "enabled": True, "verify_tls": False, "max_hours": 6})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["settings"]["base_url"], "https://nessus.test:8834")
        self.assertTrue(data["settings"]["password_set"])
        self.assertNotIn("new-secret-pw", json.dumps(data))
        row = NessusSettings.current()
        self.assertEqual((row.password, row.verify_tls, row.max_hours, row.enabled), ("new-secret-pw", False, 6, True))
        # blank password keeps the stored one
        status, data = send(self.c, "PUT", "nessus", {"password": "", "username": "gork2"})
        self.assertEqual(status, 200, data)
        row.refresh_from_db()
        self.assertEqual((row.password, row.username), ("new-secret-pw", "gork2"))
        self.assertTrue(AuditLog.objects.filter(action__startswith="nessus.").exists())

    def test_the_tick_scans_with_the_chosen_policy(self):
        row = NessusSettings.current()
        row.policy_id, row.policy_name = 5, "cw_internet"
        row.save()
        nessus_scan.request_scan(self.project, self.sub, user=self.root)
        starter = FakeClient(status={"status": "running", "progress": 0, "name": "x", "hosts": 0, "scan_end": None})
        with mock.patch.object(nessus_scan, "_client", return_value=starter):
            nessus_scan.tick()
        self.assertEqual(starter.policy_ids, [5])

    def test_policy_is_chosen_cleared_and_checked_by_the_connection_test(self):
        status, data = send(self.c, "PUT", "nessus", {"policy_id": 5, "policy_name": "cw_internet"})
        self.assertEqual((status, data["settings"]["policy_id"], data["settings"]["policy_name"]), (200, 5, "cw_internet"))
        info = {"version": "10.12.1", "templates": [], "policies": [{"id": 5, "name": "cw_internet (renamed)", "template_uuid": "t"}]}
        with mock.patch.object(nessus_client, "probe", return_value=info):
            status, data = send(self.c, "POST", "nessus/test", {})
        self.assertTrue(data["state"]["policy_found"])
        self.assertEqual(data["settings"]["policy_name"], "cw_internet (renamed)")
        with mock.patch.object(nessus_client, "probe", return_value=dict(info, policies=[])):
            status, data = send(self.c, "POST", "nessus/test", {})
        self.assertFalse(data["state"]["policy_found"])
        for bad in ({"policy_id": -1}, {"policy_id": "abc"}, {"policy_id": True}):
            self.assertEqual(send(self.c, "PUT", "nessus", bad)[0], 400, bad)
        status, data = send(self.c, "PUT", "nessus", {"policy_id": None})
        self.assertEqual((data["settings"]["policy_id"], data["settings"]["policy_name"]), (None, ""))
        # leaving policy_id out keeps it
        send(self.c, "PUT", "nessus", {"policy_id": 7, "policy_name": "x"})
        status, data = send(self.c, "PUT", "nessus", {"max_hours": 5})
        self.assertEqual(data["settings"]["policy_id"], 7)

    def test_a_newly_read_ui_token_is_remembered_on_the_settings(self):
        from cveFeed.models import NessusSettings
        row = NessusSettings.current()
        nessus_client.remember_ui_token(row)("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")
        self.assertEqual(NessusSettings.current().ui_api_token, "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")
        self.assertEqual(row.ui_api_token, "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")

    def test_bad_settings_are_refused(self):
        for body in ({"base_url": "ftp://x"}, {"folder_id": 0}, {"max_hours": 99}, {"enabled": "yes"},
                     {"base_url": "", "username": "", "password": "", "enabled": True}):
            self.assertEqual(send(self.c, "PUT", "nessus", body)[0], 400, body)

    def test_connection_test_reports_success_and_failure_and_keeps_only_safe_state(self):
        info = {"version": "10.12.1", "build": "20018", "license_type": "professional", "license_name": "Nessus Professional",
                "scan_api": False, "templates": [{"uuid": NessusSettings.DEFAULT_TEMPLATE_UUID, "title": "Basic Network Scan"}]}
        with mock.patch.object(nessus_client, "probe", return_value=info):
            status, data = send(self.c, "POST", "nessus/test", {})
        self.assertEqual((status, data["ok"], data["state"]["template_found"]), (200, True, True))
        self.assertEqual(NessusSettings.current().state["version"], "10.12.1")
        with mock.patch.object(nessus_client, "probe", side_effect=nessus_client.NessusError("API is not available")):
            status, data = send(self.c, "POST", "nessus/test", {})
        self.assertEqual((status, data["ok"], data["error"]), (200, False, "API is not available"))
        self.assertFalse(data["state"]["ok"])

    def test_the_host_scan_routes_queue_and_report(self):
        from agentapi.services import Ctx, latest_nessus_scan, request_nessus_scan
        ctx = Ctx(user=self.root)
        with mock.patch("cveFeed.tasks.nessus_tick.apply_async"):
            out = request_nessus_scan(ctx, self.project.slug, self.sub.pk)
        self.assertTrue(out["created"])
        self.assertEqual(out["status"], "queued")
        latest = latest_nessus_scan(ctx, self.project.slug, self.sub.pk)
        self.assertEqual((latest["enabled"], latest["configured"], latest["run"]["id"]), (True, True, out["id"]))
        from agentapi.services import ApiError, stop_nessus_scan
        stopped = stop_nessus_scan(ctx, self.project.slug, out["id"])
        self.assertEqual(stopped["status"], "stopped")
        with self.assertRaises(ApiError) as caught:
            request_nessus_scan(ctx, self.project.slug, 999999)
        self.assertEqual(caught.exception.status, 404)

    def test_the_queue_is_wired_into_the_worker_and_status(self):
        entry = (__import__("pathlib").Path(__file__).resolve().parents[2] / "web" / "celery-entrypoint.sh").read_text()
        self.assertIn("nessus_queue", entry.split("classic_queues+=")[1].splitlines()[0])
        from agentapi import system_status
        self.assertIn("nessus_queue", system_status.QUEUES)
        from cvengine.celery import app
        import cveFeed.tasks  # noqa: F401
        self.assertEqual(app.tasks["nessus_tick"].queue, "nessus_queue")
        from cveFeed.scan_control import PAUSE_EXEMPT_TASKS
        self.assertIn("nessus_tick", PAUSE_EXEMPT_TASKS)
        from django_celery_beat.models import PeriodicTask
        task = PeriodicTask.objects.get(name="cvengine-nessus-poll")
        self.assertEqual((task.task, task.queue, task.enabled), ("nessus_tick", "nessus_queue", True))


def _unreachable(row):
    """A ``_client`` stand-in for a Nessus that does not answer at all (connection refused)."""
    import requests
    try:
        raise requests.exceptions.ConnectionError("refused")
    except requests.exceptions.ConnectionError as exc:
        raise nessus_client.NessusError("Could not reach Nessus: ConnectionError") from exc


def _tls_broken(row):
    import requests
    try:
        raise requests.exceptions.SSLError("bad cert")
    except requests.exceptions.SSLError as exc:
        raise nessus_client.NessusError("TLS verification failed") from exc


class PentyNessusApiTests(Fixture, TestCase):
    """Penty (fork): /api/v1/penty/nessus* - a direct Nessus scan of a target as it is (no inventory), the kept raw report, and an
    unreachable Nessus."""
    API = "/api/v1/penty/"
    DNS = {"rt.test": ["93.184.216.5"], "www.rt.test": ["93.184.216.5"], "intra.rt.test": ["10.0.0.5"], "gone.rt.test": [],
           "meta.rt.test": ["169.254.169.254"]}

    def setUp(self):
        super().setUp()
        from agentapi.auth import create_token
        self.scan(names=("api.rt.test",), ip="93.184.216.5")   # same machine as www.rt.test
        _, self.token = create_token(self.root, "penty")
        stranger = User.objects.create_user("stranger", password="x")
        _, self.stranger = create_token(stranger, "stranger")
        for target, name in ((mock.patch("cveFeed.tasks.nessus_tick.apply_async"), None),
                             (mock.patch.object(nessus_scan, "_resolve", side_effect=lambda n: self.DNS.get(n, [])), None)):
            target.start()
            self.addCleanup(target.stop)

    def target(self, name):
        from targetApp.models import Domain
        return Domain.objects.create(name=name, project=self.project, insert_date=timezone.now())

    def post(self, body, token=None):
        from tests.test_agentapi import call
        return call(token or self.token, "POST", self.API + "nessus-scans", body)

    def get(self, path, token=None):
        from tests.test_agentapi import call
        return call(token or self.token, "GET", self.API + path)

    def test_the_target_itself_goes_to_nessus_without_any_inventory_and_the_same_ref_answers_it(self):
        status, data = self.post({"target_id": self.domain.id, "external_ref": "penty-run-1"})
        self.assertEqual(status, 201, data)
        self.assertEqual((data["targets"], data["direct"], data["rejected"], data["warnings"]), (["rt.test"], True, [], []))
        self.assertEqual((data["status"], data["queue_position"], data["target_id"], data["external_ref"]), ("queued", 1, self.domain.id, "penty-run-1"))
        self.assertFalse(data["report_available"])
        again_status, again = self.post({"target_id": self.domain.id, "external_ref": "penty-run-1"})
        self.assertEqual((again_status, again["id"]), (200, data["id"]))
        self.assertEqual(NessusRun.objects.count(), 1)
        status, found = self.get("nessus-scans?external_ref=penty-run-1")
        self.assertEqual((status, found["count"], found["results"][0]["id"]), (200, 1, data["id"]))
        self.assertEqual(self.get("nessus-scans")[0], 400)
        status, one = self.get(f"nessus-scans/{data['id']}")
        self.assertEqual((status, one["id"]), (200, data["id"]))

    def test_named_hosts_are_judged_by_what_they_resolve_to_now(self):
        status, data = self.post({"target_id": self.domain.id, "hosts": ["www.rt.test", "intra.rt.test", "gone.rt.test", "meta.rt.test"]})
        self.assertEqual(status, 201, data)
        self.assertEqual(data["targets"], ["www.rt.test"])
        reasons = {r["host"]: r["reason"] for r in data["rejected"]}
        self.assertIn("10.0.0.5, not a public address", reasons["intra.rt.test"])
        self.assertIn("169.254.169.254, not a public address", reasons["meta.rt.test"])
        self.assertEqual(reasons["gone.rt.test"], "does not resolve in DNS")
        for hosts in (["other.example"], ["93.184.216.5"], ["not a host!"]):
            self.assertEqual(self.post({"target_id": self.domain.id, "hosts": hosts})[0], 400, hosts)
        self.assertEqual(self.post({})[0], 400)

    def test_address_cidr_and_range_targets(self):
        cidr = self.target("93.184.216.0/28")
        status, data = self.post({"target_id": cidr.id})
        self.assertEqual((status, data["targets"]), (201, ["93.184.216.0/28"]))
        status, data = self.post({"target_id": cidr.id, "hosts": ["93.184.216.3", "93.184.216.4-6"]})
        self.assertEqual((status, data["targets"]), (201, ["93.184.216.3", "93.184.216.4-6"]))
        self.assertEqual(self.post({"target_id": cidr.id, "hosts": ["93.184.217.1"]})[0], 400)
        self.assertEqual(self.post({"target_id": cidr.id, "hosts": ["www.rt.test"]})[0], 400)
        for name, reason in (("10.0.0.0/30", "not a public address"), ("169.254.169.254", "not a public address"),
                             ("93.0.0.0/16", "more than 4096 addresses")):
            status, data = self.post({"target_id": self.target(name).id})
            self.assertEqual(status, 422, name)
            self.assertIn(reason, data["rejected"][0]["reason"], name)

    def test_excluded_hosts_are_refused_and_a_cdn_address_is_only_a_warning(self):
        from cveFeed.models import HostExclusion
        HostExclusion.objects.create(org=self.project.org, host="www.rt.test")
        from django.core.cache import cache
        cache.clear()
        status, data = self.post({"target_id": self.domain.id, "hosts": ["www.rt.test"]})
        self.assertEqual(status, 422, data)
        self.assertIn("excluded", data["rejected"][0]["reason"])
        with mock.patch.object(nessus_scan, "_shared_address", return_value=True):
            status, data = self.post({"target_id": self.domain.id})
        self.assertEqual(status, 201, data)
        self.assertIn("shared CDN or platform address", data["warnings"][0]["warning"])

    def test_switched_off_is_a_409_and_the_status_says_so(self):
        self.settings.enabled = False
        self.settings.save()
        self.assertEqual(self.post({"target_id": self.domain.id})[0], 409)
        with mock.patch("penty_api.services._nessus_reachable", return_value=True):
            status, data = self.get("nessus")
        self.assertEqual(status, 200)
        self.assertEqual((data["enabled"], data["configured"], data["reachable"], data["queued_count"]), (False, True, True, 0))

    def test_another_users_target_and_run_are_404(self):
        self.assertEqual(self.post({"target_id": self.domain.id}, token=self.stranger)[0], 404)
        _status, data = self.post({"target_id": self.domain.id})
        for path in (f"nessus-scans/{data['id']}", f"nessus-scans/{data['id']}/report"):
            self.assertEqual(self.get(path, token=self.stranger)[0], 404, path)
        self.assertEqual(self.get("nessus-scans?external_ref=x", token=self.stranger)[1]["count"], 0)

    def test_the_raw_report_is_kept_and_downloaded_and_findings_land_on_the_named_host(self):
        from datetime import timedelta
        from django.test import Client
        from startScan.models import Vulnerability
        _status, data = self.post({"target_id": self.domain.id, "hosts": ["www.rt.test"], "external_ref": "rep"})
        self.assertEqual(self.get(f"nessus-scans/{data['id']}/report")[0], 404)
        xml = xml_report("93.184.216.5", [HARD_ITEM, SOFT_ITEM])
        with mock.patch.object(nessus_scan, "_client", return_value=FakeClient(status={"status": "running", "progress": 0, "name": "x", "hosts": 0, "scan_end": None})):
            nessus_scan.tick()
        with mock.patch.object(nessus_scan, "_client", return_value=FakeClient(xml=xml)):
            nessus_scan.tick()
        status, one = self.get(f"nessus-scans/{data['id']}")
        self.assertEqual((one["status"], one["report_available"], one["partial"], one["report_size"]), ("done", True, False, len(xml)))
        self.assertEqual(one["summary"]["hosts_scanned"], 1)
        self.assertTrue(Vulnerability.objects.filter(source="nessus", subdomain__name="www.rt.test").exists())
        self.assertFalse(Vulnerability.objects.filter(source="nessus", subdomain__name="api.rt.test").exists())
        response = Client().get(self.API + f"nessus-scans/{data['id']}/report", HTTP_AUTHORIZATION=f"Bearer {self.token}")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, xml)
        self.assertEqual(response["X-Penty-Partial"], "0")
        self.assertEqual(nessus_scan.drop_old_reports(), 0)
        NessusRun.objects.filter(pk=data["id"]).update(finished_at=timezone.now() - timedelta(days=15))
        self.assertEqual(nessus_scan.drop_old_reports(), 1)
        self.assertFalse(self.get(f"nessus-scans/{data['id']}")[1]["report_available"])

    def test_a_report_of_hosts_the_inventory_does_not_know_still_finishes_and_is_kept(self):
        cidr = self.target("93.184.216.0/28")
        _status, data = self.post({"target_id": cidr.id})
        xml = xml_report("93.184.216.9", [HARD_ITEM])
        with mock.patch.object(nessus_scan, "_client", return_value=FakeClient(status={"status": "running", "progress": 0, "name": "x", "hosts": 0, "scan_end": None})):
            nessus_scan.tick()
        with mock.patch.object(nessus_scan, "_client", return_value=FakeClient(xml=xml)):
            nessus_scan.tick()
        status, one = self.get(f"nessus-scans/{data['id']}")
        self.assertEqual((one["status"], one["report_available"], one["summary"]["hosts_scanned"], one["summary"]["inconclusive"]),
                         ("done", True, 0, True))

    def test_stop_from_penty(self):
        from tests.test_agentapi import call
        _status, data = self.post({"target_id": self.domain.id})
        status, stopped = call(self.token, "POST", self.API + f"nessus-scans/{data['id']}/stop")
        self.assertEqual((status, stopped["status"], stopped["error"]), (200, "stopped", "Stopped from Penty"))
        self.assertEqual(call(self.token, "POST", self.API + f"nessus-scans/{data['id']}/stop")[0], 409)

    def test_an_unreachable_nessus_keeps_the_run_waiting_then_it_starts(self):
        from datetime import timedelta
        _status, data = self.post({"target_id": self.domain.id})
        with mock.patch.object(nessus_scan, "_client", side_effect=_unreachable):
            out = nessus_scan.tick()
        run = NessusRun.objects.get(pk=data["id"])
        self.assertEqual((out["status"], run.status, run.nessus_scan_id), ("unreachable", "queued", None))
        self.assertIsNotNone(run.unreachable_since)
        with mock.patch("penty_api.services._nessus_reachable", return_value=False):
            status, info = self.get("nessus")
        self.assertEqual((info["reachable"], bool(info["unreachable_since"])), (False, True))
        starter = FakeClient(status={"status": "running", "progress": 10, "name": "x", "hosts": 0, "scan_end": None})
        with mock.patch.object(nessus_scan, "_client", return_value=starter):
            nessus_scan.tick()  # starts it
            nessus_scan.tick()  # a poll that answers clears the mark
        run.refresh_from_db()
        self.assertEqual((run.status, run.nessus_scan_id, run.unreachable_since), ("running", 44, None))
        # unreachable while running: waits, then gives up after the time budget
        with mock.patch.object(nessus_scan, "_client", side_effect=_unreachable):
            self.assertEqual(nessus_scan.tick()["status"], "unreachable")
            run.refresh_from_db()
            self.assertEqual(run.status, "running")
            NessusRun.objects.filter(pk=run.pk).update(unreachable_since=timezone.now() - timedelta(hours=self.settings.max_hours + 1))
            nessus_scan.tick()
        run.refresh_from_db()
        self.assertEqual(run.status, "failed")

    def test_a_tls_or_login_failure_fails_the_run_at_once(self):
        _status, data = self.post({"target_id": self.domain.id})
        with mock.patch.object(nessus_scan, "_client", side_effect=_tls_broken):
            nessus_scan.tick()
        run = NessusRun.objects.get(pk=data["id"])
        self.assertEqual((run.status, run.error), ("failed", "TLS verification failed"))
        self.assertIsNone(run.unreachable_since)
