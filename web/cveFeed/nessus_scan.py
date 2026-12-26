"""On-demand Nessus Professional scans and their import into cvENGINE findings.

A person asks for a scan on one inventoried host (Hosts > host > Manage > Nessus scan, POST /api/v1/projects/<slug>/nessus-scans).
The request is queued in ``NessusRun`` and a small beat-driven task (``nessus_tick``, queue ``nessus_queue``) drives it:

* queued run: create a scan in Nessus with the vetted numeric address(es) and our own template, launch it;
* running run: ask Nessus for its status, and when it has finished export the ``.nessus`` report;
* import the report into ``ProbeObservation`` (probe ``nessus``), ``Vulnerability`` (source ``nessus``) and ``CVEMatch`` evidence;
* delete the temporary Nessus scan afterwards (best effort).

Only one Nessus scan runs at a time (a unique constraint on ``NessusRun``), which fits a Nessus Professional license. Nothing here
marks a host scanned or closes an earlier finding when the report is partial or the run failed.
"""
import gzip
import ipaddress
import logging
import re
import time
from datetime import timedelta
from xml.etree import ElementTree as ET

import requests
from django.db import IntegrityError, transaction
from django.utils import timezone

from cveFeed import nessus_client
from cveFeed.nessus_client import NessusClient, NessusError, remember_ui_token

logger = logging.getLogger(__name__)

SERVICE = "nessus"
PROBE = "nessus"
OBS_KIND = "nessus"
SOURCE = "nessus"  # Vulnerability.source and CVEMatch.source
QUEUE = "nessus_queue"
BEAT_NAME = "cvengine-nessus-poll"
CONFIRMED_TAG = "nessus-confirmed"
UNCONFIRMED_TAG = "nessus-unconfirmed"
FRESH_DAYS = 21
RESULT_EVIDENCE = 1000
MAX_TEXT = 6000
MAX_XML_BYTES = 96 * 1024 * 1024  # a report larger than this is not a report we should parse
MAX_HOSTS = 200
MAX_ITEMS_PER_HOST = 5000
MAX_RESULTS = 5000
REPORT_KEEP_DAYS = 14  # a raw report Penty has not fetched by then is dropped (the findings stay)

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_UNTESTED_MARKERS = ("has not tested for this issue", "self-reported version")


# ----------------------------------------------------------------------------- helpers

def clean(value, limit=MAX_TEXT):
    return _CONTROL.sub("", str(value or "")).strip()[:limit]


def _int(value, default=0):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _float(value):
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    if number != number or number < 0 or number > 10:  # NaN or nonsense
        return None
    return round(number, 1)


def _same_address(a, b):
    try:
        return ipaddress.ip_address(str(a).strip()) == ipaddress.ip_address(str(b).strip())
    except ValueError:
        return str(a).strip().lower() == str(b).strip().lower()


def unreachable(exc):
    """True for a Nessus that could not be reached at all (connection refused, reset or timed out): nessusd restarting or the host
    rebooting. A TLS failure, a refused login or a Nessus error answer is not that: those need a person and fail the run."""
    if not isinstance(exc, NessusError) or exc.status is not None:
        return False
    cause = exc.__cause__
    if isinstance(cause, requests.exceptions.SSLError):
        return False
    return isinstance(cause, (requests.exceptions.ConnectionError, requests.exceptions.Timeout))


def keep_report(run, xml_bytes, partial=False):
    """Store the raw .nessus report on the run (gzip) before it is imported, so Penty can fetch exactly what Nessus produced."""
    if not isinstance(xml_bytes, (bytes, bytearray)) or not xml_bytes or len(xml_bytes) > MAX_XML_BYTES:
        return
    run.report_gz = gzip.compress(bytes(xml_bytes), compresslevel=6)
    run.report_size = len(xml_bytes)
    run.report_partial = bool(partial)
    run.save(update_fields=["report_gz", "report_size", "report_partial"])


def report_bytes(run):
    """The stored raw report of ``run`` (uncompressed), or None."""
    data = run.report_gz
    if not data:
        return None
    return gzip.decompress(bytes(data))


def drop_old_reports(now=None):
    from cveFeed.models import NessusRun
    cutoff = (now or timezone.now()) - timedelta(days=REPORT_KEEP_DAYS)
    return NessusRun.objects.filter(report_gz__isnull=False, finished_at__lt=cutoff).update(report_gz=None)


def _client(row):
    return NessusClient(row.base_url, row.username, row.password, verify_tls=row.verify_tls, ui_api_token=row.ui_api_token,
                        on_ui_token_change=remember_ui_token(row))


def settings():
    from cveFeed.models import NessusSettings
    return NessusSettings.current()


def enabled():
    row = settings()
    return bool(row.enabled and row.base_url and row.username and row.password)


def _local_hosts(project_id, run=None):
    return {name.lower(): address for address, name in (run.hosts if run else {}).items()}


def serialize_run(run):
    return {
        "id": run.pk,
        "project": run.project.slug if run.project_id else "",
        "status": run.status,
        "hosts": sorted(set((run.hosts or {}).values())),
        "addresses": sorted((run.hosts or {}).keys()),
        "scan_name": run.scan_name,
        "nessus_status": run.nessus_status,
        "progress": run.progress,
        "summary": run.summary or {},
        "error": run.error,
        "requested_by": run.requested_by.username if run.requested_by_id else None,
        "created_at": run.created_at.isoformat() if run.created_at else None,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
    }


def _host_label(run):
    names = sorted(set((run.hosts or {}).values()))
    if not names:
        return "no host"
    return ", ".join(names[:4]) + (f" and {len(names) - 4} more" if len(names) > 4 else "")


def _activity_start(run):
    try:
        from cveFeed import activity
        return activity.log("run_check", f"Nessus run {run.pk} on {_host_label(run)}: started", project=run.project_id, status="running",
                            nessus_run=run.pk, hosts=sorted(set((run.hosts or {}).values())))
    except Exception:  # noqa: BLE001 - activity is telemetry
        return None


def _activity_settle(entry, run, message):
    try:
        from cveFeed import activity
        if entry is not None:
            activity.settle(entry, "failed" if run.status == "failed" else "done", message=message, nessus_run=run.pk,
                            status=run.status, findings=(run.summary or {}).get("findings", 0))
        else:
            activity.log("run_check", message, project=run.project_id, status="failed" if run.status == "failed" else "done",
                         nessus_run=run.pk)
    except Exception:  # noqa: BLE001
        pass


def finish(run, status, error="", summary=None):
    run.status = status
    run.error = clean(error, 300)
    run.finished_at = timezone.now()
    if summary is not None:
        run.summary = summary
    run.save(update_fields=["status", "error", "finished_at", "summary"])


def _delete_remote(client, scan_id):
    if not scan_id:
        return
    try:
        client.delete_scan(scan_id)
    except Exception:  # noqa: BLE001 - cleanup never fails a run
        logger.info("could not delete Nessus scan %s after run", scan_id)


# ----------------------------------------------------------------------------- requesting a scan

def _vet(project, sub):
    """Return ``(address, host)`` for a stored host of ``project`` that may be sent to Nessus; raises ``NessusError`` saying why not."""
    from cveFeed import openvas_scan
    from cveFeed.host_assessment import _admit
    try:
        _domain, host = _admit(project, sub, unattended=False)
    except ValueError as exc:
        raise NessusError(str(exc)) from exc
    if openvas_scan._platform_reason(sub):
        raise NessusError(f"{openvas_scan._platform_reason(sub)}; Nessus is not pointed at shared infrastructure")
    try:
        address = openvas_scan._address(host, project.pk)
    except ValueError as exc:
        raise NessusError("no stored address of this host is one a scanner may use") from exc
    if not address:
        raise NessusError("no address is recorded for the host yet")
    reason = openvas_scan.refuse_reason(address)
    if reason:
        raise NessusError(f"{reason}: not the project's to test")
    if openvas_scan._shared_address(address):
        raise NessusError("a platform other tenants share (its address): not the project's to test")
    return address, host


def _usable_settings():
    row = settings()
    if not row.enabled:
        raise NessusError("Nessus is not switched on: an App Admin configures it under Administration > Nessus")
    if not (row.base_url and row.username and row.password):
        raise NessusError("Nessus connection settings are incomplete: an App Admin configures them under Administration > Nessus")
    return row


def _scan_name(row, project):
    template = row.scan_name_template or "cvENGINE - {project}"
    try:
        return template.format(project=project.name, slug=project.slug)[:200]
    except (KeyError, IndexError, ValueError):
        return f"cvENGINE - {project.name}"[:200]


def _enqueue_tick(run):
    try:
        from cveFeed.tasks import nessus_tick
        nessus_tick.apply_async(queue=QUEUE)
    except Exception:  # noqa: BLE001 - the periodic tick still picks it up
        logger.warning("could not enqueue nessus_tick; the beat sweep will pick up run %s", run.pk, exc_info=True)


def request_scan(project, sub, user=None):
    """Queue one on-demand Nessus scan for one stored host. Returns ``(run, created)``. Raises ``NessusError`` when the host or the
    integration cannot be used right now."""
    from cveFeed.models import NessusRun
    row = _usable_settings()
    address, host = _vet(project, sub)
    existing = None
    for candidate in NessusRun.objects.filter(project=project, status__in=("queued", "running")).order_by("id")[:50]:
        if host in {str(n).lower() for n in (candidate.hosts or {}).values()} or any(_same_address(a, address) for a in (candidate.hosts or {})):
            existing = candidate
            break
    if existing is not None:
        return existing, False
    run = NessusRun.objects.create(project=project, status="queued", hosts={address: host}, scan_name=_scan_name(row, project), requested_by=user)
    _enqueue_tick(run)
    return run, True


class NothingToScan(NessusError):
    """No entry of a direct request may be sent to Nessus; ``rejected`` says why for each."""

    def __init__(self, message, rejected):
        super().__init__(message)
        self.rejected = rejected


# --- direct scans (Penty "Nessus Scan"): the target as it is, no inventory needed --------------------------------------------------

MAX_DIRECT_ADDRESSES = 4096


def _range_bounds(value):
    from targetApp.target_types import expand_range, range_size
    if range_size(value) > MAX_DIRECT_ADDRESSES:
        raise ValueError(f"{value} holds more than {MAX_DIRECT_ADDRESSES} addresses")
    addresses = expand_range(value)
    if not addresses:
        raise ValueError(f"{value} is not a valid address range")
    return ipaddress.ip_address(addresses[0]), ipaddress.ip_address(addresses[-1])


def _networks(value):
    """The networks an address, CIDR or range entry covers."""
    from targetApp.target_types import CIDR, IP, RANGE, classify_target
    kind = classify_target(value)
    if kind == IP:
        return [ipaddress.ip_network(value)]
    if kind == CIDR:
        return [ipaddress.ip_network(value, strict=False)]
    if kind == RANGE:
        first, last = _range_bounds(value)
        return list(ipaddress.summarize_address_range(first, last))
    return []


def clean_direct_hosts(domain, hosts):
    """The entries of a direct request, each inside the target: host names under a domain target; addresses, CIDRs or ranges inside an
    address, CIDR or range target. None/empty: the target itself. Raises ``ValueError`` for an entry that is not the target's."""
    from targetApp.target_types import DOMAIN, classify_target
    if hosts in (None, "", []):
        return [domain.name.strip().lower().rstrip(".")]
    if isinstance(hosts, str):
        hosts = re.split(r"[\s,]+", hosts)
    if not isinstance(hosts, (list, tuple)):
        raise ValueError("hosts must be a list")
    target_kind = classify_target(domain.name)
    target_nets = _networks(domain.name) if target_kind != DOMAIN else []
    out = []
    for raw in hosts:
        entry = str(raw or "").strip().lower().rstrip(".")
        if not entry:
            continue
        kind = classify_target(entry)
        if kind is None:
            raise ValueError(f"{entry} is not a host name, address, CIDR or range")
        if kind == DOMAIN:
            if target_kind != DOMAIN or not domain.includes_host(entry):
                raise ValueError(f"{entry} is not {domain.name} or under it")
        else:
            nets = _networks(entry)
            if target_kind == DOMAIN or not nets or not all(any(n.version == t.version and n.subnet_of(t) for t in target_nets) for n in nets):
                raise ValueError(f"{entry} is not inside {domain.name}")
        if entry not in out:
            out.append(entry)
    if len(out) > MAX_HOSTS:
        raise ValueError(f"at most {MAX_HOSTS} entries per Nessus scan")
    return out


def _shared_address(address):
    """Whether ``address`` is a CDN edge or a platform other customers share."""
    from cveFeed import openvas_scan
    return openvas_scan._shared_address(address)


def _resolve(name):
    """Every address ``name`` resolves to now (empty when it does not resolve)."""
    import socket
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)})
    except (socket.gaierror, UnicodeError, OSError):
        return []


def _addresses_of(value):
    """The addresses an address, CIDR or range entry covers (``ValueError`` past ``MAX_DIRECT_ADDRESSES``)."""
    out = []
    for net in _networks(value):
        if len(out) + net.num_addresses > MAX_DIRECT_ADDRESSES:
            raise ValueError(f"{value} holds more than {MAX_DIRECT_ADDRESSES} addresses")
        out += [str(a) for a in net]
    return out


def _vet_direct(project, value, banned):
    """``(addresses, warnings)`` for one entry of a direct request, or ``NessusError`` saying why it is refused. What stays checked: the
    org's exclusions and this server (``banned``, address-aware), a bug bounty scope, and that every address is a public unicast one
    (never loopback, link-local or cloud metadata, a private, CGNAT, Docker or documentation network). A name is resolved now and judged
    by every address it has; a shared CDN or platform address is a warning, not a refusal."""
    from cveFeed.bounty_gate import Gate
    from cveFeed.exclusions import normalize
    from targetApp.target_types import DOMAIN, classify_target, is_public_address
    kind = classify_target(value)
    if kind is None:
        raise NessusError("not a host name, address, CIDR or range")
    if normalize(value) in banned:
        raise NessusError("excluded from scanning (the organization's exclusions or this cvENGINE server)")
    warnings = []
    if kind == DOMAIN:
        why = Gate().refusal(project.pk, value, unattended=False)
        if why:
            raise NessusError(f"not scanned: {why}")
        addresses = _resolve(value)
        if not addresses:
            raise NessusError("does not resolve in DNS")
        shared = [a for a in addresses if _shared_address(a)]
        if shared:
            warnings.append(f"resolves to a shared CDN or platform address ({', '.join(shared[:3])}): Nessus scans the provider's edge, "
                            "not the origin server")
    else:
        try:
            addresses = _addresses_of(value)
        except ValueError as exc:
            raise NessusError(str(exc)) from exc
    for address in addresses:
        if not is_public_address(address):
            raise NessusError(f"{'resolves to ' if kind == DOMAIN else ''}{address}, not a public address: this server scans the internet "
                              "only (use a local Nessus and import the .nessus file for internal networks)")
        if normalize(address) in banned:
            raise NessusError(f"{'resolves to ' if kind == DOMAIN else ''}{address}, which is excluded from scanning or is this server")
    return addresses, warnings


def request_direct(project, domain, entries, user=None, external_ref=""):
    """Queue one Nessus scan of ``entries`` (from ``clean_direct_hosts``) exactly as given: no inventory and no Recon needed, Nessus
    resolves and discovers by itself. Each entry is vetted by ``_vet_direct``; the ones that pass become one run.
    Returns ``(run, created, rejected, warnings)``. The same ``external_ref`` answers the run it already started. Raises
    ``NothingToScan`` when no entry passes."""
    from cveFeed.exclusions import excluded_names
    from cveFeed.models import NessusRun
    ref = clean(external_ref, 120)
    if ref:
        previous = NessusRun.objects.filter(project=project, external_ref=ref).order_by("-id").first()
        if previous is not None:
            return previous, False, [], []
    row = _usable_settings()
    banned = excluded_names(project.pk)
    accepted, rejected, warnings, total = {}, [], [], 0
    for entry in entries:
        try:
            addresses, notes = _vet_direct(project, entry, banned)
        except NessusError as exc:
            rejected.append({"host": entry, "reason": exc.message})
            continue
        if total + len(addresses) > MAX_DIRECT_ADDRESSES:
            rejected.append({"host": entry, "reason": f"more than {MAX_DIRECT_ADDRESSES} addresses in one Nessus scan; start another for the rest"})
            continue
        total += len(addresses)
        accepted[entry] = entry
        warnings += [{"host": entry, "warning": note} for note in notes]
    if not accepted:
        raise NothingToScan("nothing in this request may be scanned with Nessus", rejected)
    run = NessusRun.objects.create(project=project, target=domain, status="queued", hosts=accepted, scan_name=_scan_name(row, project),
                                   requested_by=user, external_ref=ref, direct=True)
    _enqueue_tick(run)
    return run, True, rejected, warnings


def _direct_pair(run, report_host):
    """For a direct run: the ``(address, inventory host)`` a ReportHost's findings are stored under in cvENGINE, or None when the
    inventory does not know it (Penty still gets everything from the raw report)."""
    from cveFeed import openvas_scan
    name = str(report_host).strip().lower().rstrip(".")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        if openvas_scan._latest_row(run.project_id, name) is not None:
            return name, name
        return None
    names = openvas_scan._same_machine(run.project_id, name)
    if not names:
        return None
    asked = [n for n in names if n in {str(k).lower() for k in (run.hosts or {})}]  # a name the run was given wins over its neighbours
    return name, (asked or names)[0]


def queue_position(run):
    """1 for the next queued run, 2 for the one after it...; 0 when ``run`` is not queued."""
    from cveFeed.models import NessusRun
    if run.status != "queued":
        return 0
    return NessusRun.objects.filter(status="queued", id__lt=run.pk).count() + 1


def latest_for_host(project, host):
    """The newest Nessus run of ``project`` that covered ``host``, as a serialized dict or None."""
    from cveFeed.models import NessusRun
    wanted = str(host).lower()
    for run in NessusRun.objects.filter(project=project).order_by("-id")[:100]:
        if wanted in {str(n).lower() for n in (run.hosts or {}).values()}:
            return run
    return None


def stop_run(run, actor=None, reason="Stopped by a person"):
    """Stop a queued or running run (and its Nessus scan if it has one). Returns the run serialized."""
    if run.status not in ("queued", "running"):
        return serialize_run(run)
    if run.status == "running" and run.nessus_scan_id:
        try:
            with _client(settings()) as client:
                client.stop_scan(run.nessus_scan_id)
        except Exception:  # noqa: BLE001 - still mark it stopped
            logger.info("could not stop Nessus scan %s", run.nessus_scan_id, exc_info=True)
    run.status = "stopped"
    run.error = clean(reason, 300)
    run.finished_at = timezone.now()
    if run.nessus_scan_id:
        try:
            with _client(settings()) as client:
                _delete_remote(client, run.nessus_scan_id)
        except Exception:  # noqa: BLE001
            pass
    run.save(update_fields=["status", "error", "finished_at"])
    return serialize_run(run)


# ----------------------------------------------------------------------------- parsing a .nessus report

def _first_text(element, tag):
    child = element.find(tag)
    return (child.text or "") if child is not None and child.text else ""


def _parse_item(node):
    attrib = node.attrib
    severity = _int(attrib.get("severity"), 0)
    if severity < 0:
        severity = 0
    if severity > 4:
        severity = 4
    cves = []
    for child in node.findall("cve"):
        value = clean(child.text, 40).upper()
        if CVE_RE.match(value) and value not in cves:
            cves.append(value)
    see_also = []
    for line in re.split(r"[\r\n]+", _first_text(node, "see_also")):
        url = line.strip()
        if re.match(r"^https?://", url, re.I) and len(url) <= 2000 and url not in see_also:
            see_also.append(url)
        if len(see_also) >= 100:
            break
    description = clean(_first_text(node, "description"))
    lower = description.lower()
    cvss3 = _float(_first_text(node, "cvss3_base_score"))
    cvss4 = _float(_first_text(node, "cvss4_base_score"))
    cvss2 = _float(_first_text(node, "cvss_base_score"))
    score = cvss3 if cvss3 is not None else cvss4 if cvss4 is not None else cvss2
    vector = clean(_first_text(node, "cvss3_vector") or _first_text(node, "cvss4_vector") or _first_text(node, "cvss_vector"), 200)
    protocol = (attrib.get("protocol") or "tcp").strip().lower()
    if protocol not in ("tcp", "udp"):
        protocol = "tcp"
    plugin_type = clean(_first_text(node, "plugin_type") or attrib.get("pluginType"), 30).lower()
    return {
        "port": max(0, min(65535, _int(attrib.get("port"), 0))),
        "protocol": protocol,
        "svc_name": clean(attrib.get("svc_name"), 80),
        "plugin_id": clean(attrib.get("pluginID"), 20),
        "name": clean(attrib.get("pluginName"), 500),
        "family": clean(attrib.get("pluginFamily"), 120),
        "severity": severity,
        "risk_factor": clean(_first_text(node, "risk_factor"), 20),
        "plugin_type": plugin_type,
        "cves": cves,
        "cvss_score": score,
        "cvss_vector": vector,
        "synopsis": clean(_first_text(node, "synopsis"), 2000),
        "description": description,
        "solution": clean(_first_text(node, "solution"), 4000),
        "result": clean(_first_text(node, "plugin_output"), 4000),
        "see_also": see_also,
        "xref": clean(_first_text(node, "xref"), 500),
        "cpe": clean(_first_text(node, "cpe"), 255),
        "exploit_available": (_first_text(node, "exploit_available").strip().lower() == "true"),
        "exploitability_ease": clean(_first_text(node, "exploitability_ease"), 120),
        "plugin_publication_date": clean(_first_text(node, "plugin_publication_date"), 40),
        "plugin_modification_date": clean(_first_text(node, "plugin_modification_date"), 40),
        "vuln_publication_date": clean(_first_text(node, "vuln_publication_date"), 40),
        "untested": any(marker in lower for marker in _UNTESTED_MARKERS),
        "hard": bool(plugin_type in ("remote", "combined") and not any(marker in lower for marker in _UNTESTED_MARKERS)
                     and clean(_first_text(node, "plugin_output"), 1)),
    }


def parse_report(xml_bytes):
    """Parse a ``.nessus`` report into ``{report_host_name: [item, ...]}``. Refuses a DOCTYPE/ENTITY declaration before parsing and
    bounds every field and count. Raises ``ValueError`` for anything that is not a Nessus report."""
    if not isinstance(xml_bytes, (bytes, bytearray)) or not xml_bytes:
        raise ValueError("empty Nessus report")
    if len(xml_bytes) > MAX_XML_BYTES:
        raise ValueError("Nessus report is too large")
    head = bytes(xml_bytes[:65536]).upper()
    if b"<!DOCTYPE" in head or b"<!ENTITY" in head:
        raise ValueError("Nessus report declares a DTD or entities; refused")
    try:
        root = ET.fromstring(bytes(xml_bytes))
    except ET.ParseError as exc:
        raise ValueError(f"Nessus report is not valid XML ({exc})") from exc
    if root.tag != "NessusClientData_v2":
        raise ValueError("not a NessusClientData_v2 report")
    out = {}
    for host_node in root.findall(".//ReportHost")[:MAX_HOSTS]:
        name = clean(host_node.attrib.get("name") or "", 300)
        if not name:
            continue
        items = []
        for node in host_node.findall("ReportItem")[:MAX_ITEMS_PER_HOST]:
            item = _parse_item(node)
            if not item["plugin_id"] or not item["name"]:
                continue
            if item["severity"] == 0 and not item["cves"]:
                continue  # info-only plugin results are noise, not findings
            items.append(item)
        out[name] = items
    return out


# ----------------------------------------------------------------------------- storing results

def _port_label(ev):
    return f"{_int(ev.get('port'), 0)}/{ev.get('protocol') or 'tcp'}"


def _product(ev):
    return f"nessus:{ev.get('plugin_id','')}:{_port_label(ev)}"[:120]


def _where(sub, ev):
    return f"{sub.name}:{_int(ev.get('port'), 0)}"


def _description(ev):
    head = (f"Nessus plugin {ev.get('plugin_id')} ({ev.get('family') or 'unknown family'}, {ev.get('plugin_type') or 'unknown type'}); "
            f"severity {ev.get('severity')}" + (f", CVSS {ev.get('cvss_score')}" if ev.get('cvss_score') is not None else "")
            + ("; confirmed by a remote check." if ev.get("hard") else "; not hard evidence on its own."))
    return "\n\n".join(part for part in (head, ev.get("synopsis"), ev.get("description")) if part)[:MAX_TEXT]


def record_observations(project_id, domain_id, host, found, scanned_now):
    from cveFeed.models import ProbeObservation
    now = timezone.now()
    host = host.lower()
    keys = set()
    for item in found:
        port = _int(item.get("port"), 0)
        product = _product(item)
        keys.add((port, product))
        ProbeObservation.objects.update_or_create(
            project_id=project_id, host=host, probe=PROBE, port=port, kind=OBS_KIND, product=product,
            defaults={"domain_id": domain_id, "outcome": "found", "confidence": 0.95 if item.get("hard") else 0.5,
                      "source": SOURCE, "evidence": item, "observed_at": now},
        )
    if scanned_now:
        stale = ProbeObservation.objects.filter(project_id=project_id, host=host, probe=PROBE, kind=OBS_KIND, outcome="found")
        for row in stale:
            if (row.port, row.product) not in keys:
                row.outcome, row.confidence, row.observed_at = "absent", 0.0, now
                row.save(update_fields=["outcome", "confidence", "observed_at"])


def apply_observations(sub):
    from cveFeed import correlation
    from cveFeed.models import CVEEntry, CVEMatch, ProbeObservation
    from cveFeed.openvas_scan import identified
    from cvengine.tasks import save_vulnerability
    domain = sub.target_domain
    cutoff = timezone.now() - timedelta(days=FRESH_DAYS)
    observations = list(ProbeObservation.objects.filter(project_id=domain.project_id, host=sub.name.lower(), probe=PROBE, kind=OBS_KIND))
    live = [o for o in observations if o.outcome == "found" and o.observed_at >= cutoff]
    gone = [o for o in observations if o.outcome == "absent"]
    keep, matches, rows = set(), set(), []
    cve_ids = {c for o in live for c in (o.evidence.get("cves") or [])}
    known = {c.cve_id: c for c in CVEEntry.objects.filter(cve_id__in=cve_ids).exclude(status__icontains="reject").exclude(local_only=True)
             .only("id", "cve_id", "affected")}
    for obs in live:
        ev = obs.evidence
        port_label = _port_label(ev)
        where = _where(sub, ev)
        template_id = f"nessus:{ev.get('plugin_id')}"[:200]
        keep.add((template_id, where))
        hard = bool(ev.get("hard"))
        save_vulnerability(
            target_domain=domain, scan_history=sub.scan_history, subdomain=sub, http_url=where,
            name=f"Nessus: {ev.get('name')}"[:500], severity=_int(ev.get("severity"), 0),
            description=_description(ev), impact=None, remediation=ev.get("solution") or None,
            source=SOURCE, template_id=template_id, type="nessus",
            cvss_score=ev.get("cvss_score") if ev.get("cvss_score") is not None else (_int(ev.get("severity"), 0) or None),
            cvss_metrics=ev.get("cvss_vector") or None,
            extracted_results=[ev.get("result") or ""][:1] if ev.get("result") else None,
            cve_ids=list(ev.get("cves") or []), references=list(ev.get("see_also") or []),
            tags=["nessus", CONFIRMED_TAG if hard else UNCONFIRMED_TAG],
            request=f"Nessus plugin {ev.get('plugin_id')} ({ev.get('name')}) against {where}"[:2000],
            response=ev.get("result") or None,
        )
        product = f"Nessus plugin {ev.get('plugin_id')} on {port_label}"[:255]
        seen = identified({"cpe": ev.get("cpe") or "", "result": ev.get("result") or ""})
        for cve_id in ev.get("cves") or []:
            cve = known.get(cve_id)
            if cve is None:
                continue
            matches.add((cve.id, product))
            rows.append({
                "cve_entry_id": cve.id, "subdomain_id": sub.id, "source": SOURCE, "matched_product": product,
                "matched_version": (seen.get("installed_version") or "")[:100],
                "version_in_range": True if hard else None,
                "confidence": 0.95 if hard else 0.55,
                "scan_history_id": sub.scan_history_id, "distro_status": "no_data", "distro_fixed_version": "",
                "evidence": {
                    "source": SOURCE, "plugin_id": ev.get("plugin_id"), "plugin_name": ev.get("name"),
                    "plugin_family": ev.get("family"), "plugin_type": ev.get("plugin_type"),
                    "port": port_label, "severity": ev.get("severity"), "cvss_score": ev.get("cvss_score"),
                    "result": (ev.get("result") or "")[:RESULT_EVIDENCE], "tested_at": obs.observed_at.isoformat(),
                    "confirmed": hard,
                    **{k: v for k, v in seen.items() if v},
                },
            })
    correlation.save_matches(rows)
    now = timezone.now()
    for row in rows:
        hard = bool(row["evidence"].get("confirmed"))
        mine = CVEMatch.objects.filter(subdomain_id=sub.id, cve_entry_id=row["cve_entry_id"], source=SOURCE,
                                        matched_product=row["matched_product"])
        if hard:
            mine.update(template_result="vulnerable", template_id=("nessus:" + str(row["evidence"].get("plugin_id")))[:128],
                        template_tested_at=now)
        else:
            mine.filter(template_id__startswith="nessus:").update(template_result="", template_tested_at=now)
    absent = {(f"nessus:{o.evidence.get('plugin_id')}", f"{sub.name}:{_int(o.evidence.get('port'), 0)}") for o in gone if o.evidence.get("plugin_id")}
    products = {f"Nessus plugin {o.evidence.get('plugin_id')} on {_port_label(o.evidence)}"[:255] for o in gone if o.evidence.get("plugin_id")} | {p for _c, p in matches}
    resolved = resolve_missing(domain, sub, absent - keep, matches, products)
    return len(keep), len(matches), resolved


def resolve_missing(domain, sub, gone, matches, products):
    from cveFeed.models import CVEMatch
    from startScan.models import Vulnerability
    count = 0
    if gone:
        for vuln in Vulnerability.objects.filter(target_domain=domain, subdomain__name=sub.name, source=SOURCE, open_status=True):
            if (vuln.template_id, vuln.http_url) in gone:
                vuln.open_status = False
                vuln.save(update_fields=["open_status"])
                count += 1
    stale = [m.pk for m in CVEMatch.objects.filter(subdomain=sub, source=SOURCE, matched_product__in=products)
             if (m.cve_entry_id, m.matched_product) not in matches]
    if stale:
        CVEMatch.objects.filter(pk__in=stale).update(template_result="no_match", template_tested_at=timezone.now())
        CVEMatch.objects.filter(pk__in=stale, remediation_status="open", assignee__isnull=True).update(
            ai_verdict="not_affected", confidence=0.0, updated_at=timezone.now(),
            ai_reason="Closed automatically: a later Nessus scan of this host no longer reports this result.")
    return count


def _match_host(run, report_host):
    """The ``(address, host)`` of the run a ReportHost belongs to, or None."""
    for address, host in (run.hosts or {}).items():
        if _same_address(report_host, address) or str(report_host).strip().lower() == str(host).strip().lower():
            return address, host
    return None


def import_report(run, xml_bytes, partial=False):
    """Import a ``.nessus`` report for ``run``. Returns the run summary; raises ``ValueError``/``NessusError`` when nothing usable came back."""
    from cveFeed import ledger, openvas_scan
    parsed = parse_report(xml_bytes)
    if not parsed:
        raise ValueError("Nessus report names no hosts")
    summary = {"results": 0, "hosts_scanned": 0, "hosts_not_scanned": 0, "findings": 0, "evidence": 0, "resolved": 0,
               "without_cve": 0, "partial": bool(partial), "report_hosts": len(parsed)}
    names = []
    matched_any = False
    for report_host, items in parsed.items():
        pair = _direct_pair(run, report_host) if run.direct else _match_host(run, report_host)
        if pair is None:
            summary["not_in_batch"] = summary.get("not_in_batch", 0) + len(items)
            continue
        matched_any = True
        address, host = pair
        sub = openvas_scan._latest_row(run.project_id, host) if host else None
        if sub is None:
            summary["hosts_not_scanned"] += 1
            continue
        summary["results"] += len(items)
        summary["without_cve"] += sum(1 for i in items if not i.get("cves"))
        record_observations(run.project_id, sub.target_domain_id, host, items, scanned_now=not partial)
        findings, evidence, resolved = apply_observations(sub)
        summary["hosts_scanned"] += 1
        summary["findings"] += findings
        summary["evidence"] += evidence
        summary["resolved"] += resolved
        names.append(host)
        names += [n for n in openvas_scan._same_machine(run.project_id, address) if n not in names]
    if not matched_any and not run.direct:
        raise ValueError("Nessus report named no host of this run")
    summary["inconclusive"] = not summary.get("hosts_scanned")
    if names or not run.direct:
        ledger.record(SERVICE if summary["hosts_scanned"] else "nessus-failed", names, run.project_id)
    return summary


# ----------------------------------------------------------------------------- the tick

def _process_running(run, row):
    client = _client(row)
    keep_remote = True
    try:
        status = client.scan_status(run.nessus_scan_id)
        if run.unreachable_since is not None:
            run.unreachable_since = None
            run.save(update_fields=["unreachable_since"])
        run.nessus_status = status["status"] or run.nessus_status
        run.progress = status["progress"]
        run.save(update_fields=["nessus_status", "progress"])
        if status["status"] in nessus_client.TERMINAL_OK:
            keep_remote = False
            try:
                xml = client.export_nessus(run.nessus_scan_id)
                keep_report(run, xml)
                summary = import_report(run, xml)
            except Exception as exc:  # noqa: BLE001
                finish(run, "failed", f"the Nessus report could not be imported ({type(exc).__name__}: {clean(exc, 160)})")
                return
            finish(run, "done", summary=summary)
            return
        if status["status"] in nessus_client.TERMINAL_FAILED:
            keep_remote = False
            finish(run, "failed", f"Nessus scan ended as {status['status']}")
            return
        deadline = (run.started_at or run.created_at) + timedelta(hours=max(1, int(row.max_hours or 4)))
        if timezone.now() > deadline:
            keep_remote = False
            try:
                client.stop_scan(run.nessus_scan_id)
            except Exception:  # noqa: BLE001
                pass
            try:
                xml = client.export_nessus(run.nessus_scan_id, wait_seconds=30)
                keep_report(run, xml, partial=True)
                summary = import_report(run, xml, partial=True)
                summary["stopped_at_budget"] = True
                finish(run, "done", "stopped at its time budget; the results found so far were kept", summary=summary)
            except Exception:  # noqa: BLE001
                finish(run, "failed", "Nessus scan exceeded its time budget")
    finally:
        if not keep_remote:
            _delete_remote(client, run.nessus_scan_id)
        client.close()


def _start_queued(run, row):
    try:
        client = _client(row)
    except Exception as exc:  # noqa: BLE001 - a login that fails must not leave the run claimed with no Nessus scan
        return exc
    try:
        created = client.create_scan(run.scan_name or f"cvENGINE - {run.project.slug}", list((run.hosts or {}).keys()),
                                     template_uuid=row.template_uuid, folder_id=row.folder_id, policy_id=row.policy_id)
        run.nessus_scan_id = created["id"]
        run.nessus_scan_uuid = created.get("uuid") or ""
        run.started_at = timezone.now()
        run.save(update_fields=["nessus_scan_id", "nessus_scan_uuid", "started_at"])
        client.launch_scan(run.nessus_scan_id)
        run.nessus_status = "running"
        run.progress = 0
        run.save(update_fields=["nessus_status", "progress"])
    except Exception as exc:  # noqa: BLE001
        _delete_remote(client, run.nessus_scan_id)
        client.close()
        return exc
    client.close()
    return None


def _waited_too_long(run, row):
    """A run gives up waiting for an unreachable Nessus after its time budget (``max_hours``)."""
    since = run.unreachable_since
    return since is not None and timezone.now() - since > timedelta(hours=max(1, int(row.max_hours or 4)))


def _mark_unreachable(run):
    if run.unreachable_since is None:
        run.unreachable_since = timezone.now()
        run.save(update_fields=["unreachable_since"])


def tick():
    """One step: poll the running run, else start the oldest queued run. Safe to call from beat and from the request that queued."""
    from cveFeed import scan_control
    from cveFeed.models import NessusRun
    row = settings()
    result = {"started": None, "finished": None, "status": None}
    try:
        drop_old_reports()
    except Exception:  # noqa: BLE001 - housekeeping never stops the tick
        logger.info("could not drop old Nessus reports", exc_info=True)
    if not row.enabled:
        now = timezone.now()
        NessusRun.objects.filter(status="queued").update(status="stopped", error="Nessus integration is switched off", finished_at=now)
        for active in NessusRun.objects.filter(status="running"):
            finish(active, "stopped", "Nessus integration is switched off")
        return result
    running = NessusRun.objects.filter(status="running").order_by("id").first()
    if running is not None:
        if scan_control.pause_requested():
            if running.nessus_scan_id:
                try:
                    with _client(row) as client:
                        client.stop_scan(running.nessus_scan_id)
                        _delete_remote(client, running.nessus_scan_id)
                except Exception:  # noqa: BLE001
                    pass
            finish(running, "stopped", "scanning is paused by an App Admin")
            return {**result, "finished": running.pk, "status": running.status}
        if running.nessus_scan_id is None:
            return result
        entry = _activity_start(running)
        try:
            _process_running(running, row)
        except NessusError as exc:
            if unreachable(exc) and not _waited_too_long(running, row):
                _mark_unreachable(running)
                return {**result, "status": "unreachable"}
            finish(running, "failed", exc.message)
        except Exception as exc:  # noqa: BLE001
            logger.exception("Nessus run %s failed", running.pk)
            finish(running, "failed", f"Nessus run failed ({type(exc).__name__})")
        running.refresh_from_db()
        if running.status != "running":
            message = (f"Nessus run {running.pk} on {_host_label(running)}: {running.status}"
                       + (f" ({running.error})" if running.error else "")
                       + (f", {(running.summary or {}).get('findings', 0)} finding(s) imported" if running.status == "done" else ""))
            _activity_settle(entry, running, message)
            result.update({"finished": running.pk, "status": running.status})
        return result
    if scan_control.pause_requested():
        return result
    queued = NessusRun.objects.filter(status="queued").order_by("id").first()
    if queued is None:
        return result
    now = timezone.now()
    try:
        with transaction.atomic():
            claimed = NessusRun.objects.filter(pk=queued.pk, status="queued").update(status="running", started_at=now)
            if not claimed:
                return result
            running = NessusRun.objects.get(pk=queued.pk)
    except (IntegrityError, NessusRun.DoesNotExist):
        return result
    entry = _activity_start(running)
    error = _start_queued(running, row)
    if error is not None and unreachable(error) and not _waited_too_long(running, row):
        # Nessus is down for now: give the run back to the queue untouched, it starts when Nessus answers again
        NessusRun.objects.filter(pk=running.pk, status="running").update(status="queued", started_at=None, nessus_scan_id=None,
                                                                        nessus_scan_uuid="", unreachable_since=running.unreachable_since or now)
        _activity_settle(entry, running, f"Nessus run {running.pk} waits: Nessus cannot be reached right now")
        return {**result, "status": "unreachable"}
    if error is not None:
        finish(running, "failed", getattr(error, "message", None) or f"Nessus could not start the scan ({type(error).__name__})")
        _activity_settle(entry, running, f"Nessus run {running.pk} on {_host_label(running)} failed: {running.error}")
    result.update({"started": running.pk, "status": running.status})
    return result
