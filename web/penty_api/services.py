"""The Penty API's service layer: every function takes the request's ``Ctx`` and answers JSON-ready data or raises ``ApiError``.

Tenancy is cvENGINE's own: projects and targets are read and written through ``agentapi.services`` (``get_project`` and friends), so the token's
user sees and changes exactly what it could through ``/api/v1/``."""
import re

from django.db import transaction
from django.utils import timezone

from agentapi import services as svc
from agentapi.services import ApiError
from penty_api import checks as catalog
from penty_api.models import PentyScan, ScanProfile
from tenancy import roles

API_VERSION = 1
PAGE_SIZE_MAX = 500
SCAN_STATUS_NAMES = {-1: 'queued', 0: 'failed', 1: 'running', 2: 'success', 3: 'aborted'}
REMEDIATION_STATUSES = ('open', 'in_progress', 'fixed', 'accepted_risk', 'false_positive')
HOST_RE = re.compile(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$')
EXCERPT = 65536


def _iso(value):
    return value.isoformat() if value else None


def _page(params):
    try:
        page = max(1, int(params.get('page', 1)))
        size = int(params.get('page_size', 100))
    except (TypeError, ValueError, OverflowError):
        raise ApiError(400, 'page and page_size must be integers')
    return page, min(PAGE_SIZE_MAX, max(1, size))


def _paged(rows, params, serialize):
    """One page of a queryset or list: ``{count, page, page_size, next, results}``; ``next`` is the next page number or null."""
    page, size = _page(params)
    total = rows.count() if hasattr(rows, 'count') and not isinstance(rows, list) else len(rows)
    start = (page - 1) * size
    chunk = rows[start:start + size]
    return {'count': total, 'page': page, 'page_size': size, 'next': page + 1 if start + size < total else None,
            'results': [serialize(r) for r in chunk]}


# --- instance --------------------------------------------------------------------------------------------------------------------------

def health(ctx):
    """Liveness for Penty's integration check: the database answers, whether a scanner is live, and how many scans are active."""
    from startScan.models import ScanHistory
    active = ScanHistory.objects.filter(scan_status__in=(-1, 1)).count()
    scanner_live = False
    try:
        from datetime import timedelta
        from agentapi.models import Agent
        scanner_live = Agent.objects.filter(kind='scanner', last_seen__gte=timezone.now() - timedelta(minutes=10)).exists()
    except Exception:  # noqa: BLE001 - a field renamed upstream must not make the health check fail
        scanner_live = None
    from django.conf import settings
    version = ''
    try:
        with open(settings.VERSION_FILE, encoding='utf-8') as fh:
            version = fh.read().strip()[:40]
    except (OSError, AttributeError):
        pass
    return {'status': 'ok' if scanner_live is not False else 'degraded', 'version': version, 'api_version': API_VERSION,
            'database': True, 'scanner_live': scanner_live, 'active_scans': active, 'user': ctx.user.username}


# --- projects and targets --------------------------------------------------------------------------------------------------------------

def _project(p):
    return {'id': p.id, 'name': p.name, 'slug': p.slug}


def list_projects(ctx):
    from dashboard.models import Project
    return [_project(p) for p in Project.objects.filter(id__in=list(svc._allowed_ids(ctx.user))).order_by('name')]


def create_project(ctx, name):
    """The project named ``name`` in the caller's organization, created when missing (needs the organization's admin role). Answers
    ``(project, created)``."""
    from django.utils.text import slugify
    from dashboard.models import AuditLog, Project
    svc.require_write_token(ctx)
    name = str(name or '').strip()
    if not 2 <= len(name) <= 100:
        raise ApiError(400, 'project names are 2 to 100 characters')
    if roles.is_reserved_project(name):
        raise ApiError(400, f'"{name}" is reserved')
    org, _ = svc._current_org(ctx.user)
    if org is None:
        raise ApiError(403, 'you are not a member of any organization')
    existing = Project.objects.filter(org=org, name__iexact=name).first()
    if existing:
        return _project(existing), False
    if not roles.can_manage_org(ctx.user, org.id):
        raise ApiError(403, f'creating a project in "{org.name}" needs the admin role there')
    base = slugify(name)[:50] or 'project'
    slug, n = base, 2
    while Project._base_manager.filter(slug=slug).exists() or roles.is_reserved_project(slug):
        slug, n = f'{base}-{n}', n + 1
    project = Project.objects.create(name=name, slug=slug, insert_date=timezone.now(), org=org)
    AuditLog.objects.create(actor=ctx.user, actor_name=ctx.user.username, action='project.create', target=name[:300], org_id=org.pk,
                            detail={'via': 'penty'})
    return _project(project), True


def _target(d):
    return {'id': d.id, 'name': d.name, 'description': d.description, 'project_slug': d.project.slug if d.project_id else None,
            'discovery_mode': d.discovery_mode, 'created': _iso(d.insert_date), 'last_scan': _iso(d.start_scan_date)}


def _domain(ctx, target_id, write=False):
    """The target with this id and its project, through the caller's own project access (404 for one it cannot see)."""
    from targetApp.models import Domain
    domain = Domain.objects.filter(id=target_id).select_related('project').first()
    if domain is None or domain.project_id is None:
        raise ApiError(404, 'target not found', field='target_id')
    try:
        project, _ = svc.get_one_project(ctx, domain.project.slug, write=write)
    except ApiError as exc:
        if exc.status == 404:
            raise ApiError(404, 'target not found', field='target_id')
        raise
    return domain, project


def create_target(ctx, project_slug, name, description='', discovery_mode='manual'):
    """A target (domain or IP) in the project, created when missing. A name another project of the organization holds is a 409. Answers
    ``(target, created)``. Nothing is scanned here: Penty starts scans itself."""
    from targetApp.models import Domain
    project, _ = svc.get_one_project(ctx, project_slug, write=True)
    value = str(name or '').strip().lower().rstrip('.')
    if not value:
        raise ApiError(400, 'missing field(s): name', field='name')
    if '/' in value and not value.replace('.', '').replace('/', '').isdigit():
        raise ApiError(400, 'give a host name or an IP address, not a URL', field='name')
    if discovery_mode not in ('manual', 'passive', 'standard', 'deep'):
        raise ApiError(400, 'discovery_mode must be manual, passive, standard or deep', field='discovery_mode')
    existing = Domain.objects.filter(project=project, name=value).first()
    if existing:
        return _target(existing), False
    out = svc.add_target(ctx, project.slug, value, description=str(description or '')[:1000], discover=False, mode=discovery_mode)
    if out['created']:
        return _target(Domain.objects.select_related('project').get(id=out['created'][0]['id'])), True
    if out.get('excluded'):
        raise ApiError(409, f'{value} is excluded for this organization and is never scanned', field='name')
    raise ApiError(409, f'{value} already belongs to another project of this organization', field='name')


def get_target(ctx, target_id):
    domain, _ = _domain(ctx, target_id)
    return _target(domain)


PENTY_MAX_RAISE = 'standard'  # the deepest mode the Penty integration may raise a target to on its own


def set_target_discovery_mode(ctx, target_id, discovery_mode):
    """``manual`` keeps cvENGINE from scanning the target on its own (only Penty starts scans); the other modes let its own continuous
    monitoring run in that mode.

    cvENGINE lets an API token only lower this mode (a person raises it in the web interface). Penty decides it per project type (a managed
    service is monitored, every other project is manual), so the Penty integration may also raise it, up to ``standard`` and only for an
    administrator of the target's organization; every change is audited as coming from Penty. ``deep`` stays a person's choice."""
    from cveFeed.admin_api import audit
    from targetApp.models import Domain
    domain, project = _domain(ctx, target_id, write=True)
    if discovery_mode not in {m for m, _label in Domain.DISCOVERY_MODES}:
        raise ApiError(400, 'discovery_mode must be standard, deep, passive or manual', field='discovery_mode')
    order = ('manual', 'passive', 'standard', 'deep')
    raising = order.index(discovery_mode) > order.index(domain.discovery_mode)
    if raising and order.index(discovery_mode) > order.index(PENTY_MAX_RAISE):
        raise ApiError(403, f'discovery_mode: the Penty integration raises a target to {PENTY_MAX_RAISE} at most; a person chooses deep',
                       field='discovery_mode')
    if raising and not (ctx.user.is_superuser or roles.can_manage_org(ctx.user, project.org_id)):
        raise ApiError(403, 'discovery_mode: raising it needs the admin role of the organization', field='discovery_mode')
    if domain.discovery_mode != discovery_mode:
        audit(ctx.user, 'target.discovery_mode', domain.name, project.org, project=project.slug, was=domain.discovery_mode,
              now=discovery_mode, via='penty')
        domain.discovery_mode = discovery_mode
        domain.save(update_fields=['discovery_mode'])
    return _target(domain)


# --- scan profiles ---------------------------------------------------------------------------------------------------------------------

def _profile(p):
    return {'id': p.id, 'name': p.name, 'description': p.description, 'system_key': p.system_key, 'discovery': p.discovery,
            'checks': list(p.checks or []), 'stages': catalog.stages_for(p.checks or []), 'force': p.force,
            'created': _iso(p.created_at), 'updated': _iso(p.updated_at)}


def _require_profile_admin(ctx):
    """Profiles are instance-wide: an App Admin or an organization admin manages them."""
    svc.require_write_token(ctx)
    if ctx.user.is_superuser:
        return
    from dashboard.models import OrgMembership
    if not OrgMembership.objects.filter(user=ctx.user, role=roles.ADMIN).exists():
        raise ApiError(403, 'managing scan profiles needs the admin role of an organization')


def _clean_profile(data, partial=False):
    out = {}
    if not partial or 'name' in data:
        name = str(data.get('name') or '').strip()
        if not 2 <= len(name) <= 120:
            raise ApiError(400, 'name must be 2 to 120 characters', field='name')
        out['name'] = name
    if 'description' in data:
        out['description'] = str(data.get('description') or '')[:2000]
    if not partial or 'discovery' in data:
        discovery = str(data.get('discovery') or 'standard').strip().lower()
        if discovery not in catalog.DISCOVERY_MODES:
            raise ApiError(400, f'discovery must be one of {", ".join(catalog.DISCOVERY_MODES)}', field='discovery')
        out['discovery'] = discovery
    if not partial or 'checks' in data:
        try:
            out['checks'] = catalog.clean_checks(data.get('checks') or [])
        except ValueError as exc:
            raise ApiError(400, str(exc), field='checks')
    if 'force' in data:
        out['force'] = bool(data['force'])
    return out


def list_profiles(ctx):
    return [_profile(p) for p in ScanProfile.objects.all()]


def get_profile(ctx, profile_id):
    p = ScanProfile.objects.filter(id=profile_id).first()
    if p is None:
        raise ApiError(404, 'profile not found', field='profile_id')
    return _profile(p)


def create_profile(ctx, data):
    """A new profile; a ``system_key`` already in use answers that profile updated instead (Penty's seeding is idempotent)."""
    _require_profile_admin(ctx)
    values = _clean_profile(data)
    key = str(data.get('system_key') or '').strip()[:40] or None
    if key:
        existing = ScanProfile.objects.filter(system_key=key).first()
        if existing:
            return update_profile(ctx, existing.id, data), 200
    if ScanProfile.objects.filter(name__iexact=values['name']).exists():
        raise ApiError(409, f'a profile named "{values["name"]}" already exists', field='name')
    p = ScanProfile.objects.create(system_key=key, **values)
    return _profile(p), 201


def update_profile(ctx, profile_id, data):
    _require_profile_admin(ctx)
    p = ScanProfile.objects.filter(id=profile_id).first()
    if p is None:
        raise ApiError(404, 'profile not found', field='profile_id')
    values = _clean_profile(data, partial=True)
    if 'name' in values and ScanProfile.objects.filter(name__iexact=values['name']).exclude(id=p.id).exists():
        raise ApiError(409, f'a profile named "{values["name"]}" already exists', field='name')
    for key, value in values.items():
        setattr(p, key, value)
    p.save()
    return _profile(p)


def delete_profile(ctx, profile_id):
    _require_profile_admin(ctx)
    deleted, _ = ScanProfile.objects.filter(id=profile_id).delete()
    if not deleted:
        raise ApiError(404, 'profile not found', field='profile_id')
    return {'deleted': True}


def ensure_system_profiles():
    """Create the system profiles that are missing (an existing one is left as an administrator changed it)."""
    for key, spec in catalog.SYSTEM_PROFILES.items():
        if ScanProfile.objects.filter(system_key=key).exists():
            continue
        name, n = spec['name'], 2
        while ScanProfile.objects.filter(name__iexact=name).exists():
            name, n = f'{spec["name"]} {n}', n + 1
        ScanProfile.objects.create(system_key=key, name=name, description=spec['description'], discovery=spec['discovery'],
                                   checks=catalog.clean_checks(spec['checks']))


# --- scans -----------------------------------------------------------------------------------------------------------------------------

PIPELINE_STAGES = ('nmap_scan', 'rdp_screenshot', 'web_screenshot', 'db_exposure_scan', 'nuclei_light_scan', 'nuclei_netdetect_scan', 'wafw00f',
                   'route_auth_scan', 'dir_scan', 'secrets_scan', 'ssh_probe', 'version_probes', 'java_runtime', 'version_sources', 'wpscan', 'node2shell',
                   'cve_correlation', 'nuclei_targeted_scan', 'triage', 'asset_changes')


def _progress(scan, meta):
    """A rough percentage from the scan's activity rows: the stages done against the stages its profile runs (discovery counts as one)."""
    from startScan.models import ScanActivity
    rows = list(ScanActivity.objects.filter(scan_of=scan).values_list('name', 'title', 'status'))
    done = sum(1 for _, _, status in rows if status in (0, 2, 3))
    running = [title or name for name, title, status in rows if status == 1]
    stages = set(meta.stages) if meta is not None and meta.stages else set(PIPELINE_STAGES)
    expected = len([s for s in PIPELINE_STAGES if s in stages]) + 1
    if scan.scan_status == 2:
        percent = 100
    elif scan.scan_status == -1:
        percent = 0
    else:
        percent = min(99, int(done * 100 / max(expected, done + 1)))
    return {'percent': percent, 'completed_stages': done, 'expected_stages': expected, 'running': running}


def _scan(scan, detail=True):
    try:
        meta = scan.penty
    except PentyScan.DoesNotExist:
        meta = None
    out = {'id': scan.id, 'target': {'id': scan.domain_id, 'name': scan.domain.name},
           'project_slug': scan.domain.project.slug if scan.domain.project_id else None,
           'profile': {'id': meta.profile_id, 'name': meta.profile_name} if meta else None,
           'external_ref': meta.external_ref if meta else '', 'hosts': list(meta.hosts) if meta else [],
           'kind': 'hosts' if 'host_pipeline' in (scan.tasks or []) else 'discovery',
           'status': scan.scan_status, 'status_name': SCAN_STATUS_NAMES.get(scan.scan_status, str(scan.scan_status)),
           'started': _iso(scan.start_scan_date), 'finished': _iso(scan.stop_scan_date), 'error': scan.error_message or ''}
    if detail:
        from startScan.models import Subdomain, Vulnerability
        out['progress'] = _progress(scan, meta)
        out['counts'] = {'hosts': Subdomain.objects.filter(scan_history=scan).count(),
                         'vulnerabilities': Vulnerability.objects.filter(scan_history=scan).count()}
    return out


def _scan_row(ctx, scan_id, write=False):
    from startScan.models import ScanHistory
    scan = ScanHistory.objects.filter(id=scan_id).select_related('domain__project').first()
    if scan is None or scan.domain is None:
        raise ApiError(404, 'scan not found')
    _domain(ctx, scan.domain_id, write=write)
    return scan


def get_scan(ctx, scan_id):
    return _scan(_scan_row(ctx, scan_id))


def find_scans(ctx, params):
    """The scans Penty started with ``external_ref`` (newest first), limited to what the caller can see."""
    ref = str(params.get('external_ref') or '').strip()
    if not ref:
        raise ApiError(400, 'external_ref is required')
    allowed = list(svc._allowed_ids(ctx.user))
    rows = PentyScan.objects.filter(external_ref=ref, scan__domain__project_id__in=allowed).select_related(
        'scan__domain__project').order_by('-scan_id')
    return {'count': len(rows), 'results': [_scan(r.scan) for r in rows]}


def _clean_hosts(domain, hosts):
    if hosts in (None, ''):
        return []
    if isinstance(hosts, str):
        hosts = re.split(r'[\s,]+', hosts)
    if not isinstance(hosts, (list, tuple)):
        raise ApiError(400, 'hosts must be a list of host names', field='hosts')
    names = []
    for raw in hosts:
        name = str(raw or '').strip().lower().rstrip('.')
        if not name:
            continue
        if not HOST_RE.match(name):
            raise ApiError(400, f'{name} is not a host name', field='hosts')
        if not domain.includes_host(name):
            raise ApiError(400, f'{name} is not {domain.name} or under it', field='hosts')
        if name not in names:
            names.append(name)
    if len(names) > 200:
        raise ApiError(400, 'at most 200 hosts per scan', field='hosts')
    return names


def _busy():
    """A scan that holds its target: any queued one, and a running one inside cvENGINE's duplicate window (an old row a restart left
    "running" does not block the target)."""
    from datetime import timedelta
    from django.db.models import Q
    from cveFeed import discovery
    cutoff = timezone.now() - timedelta(seconds=discovery.DUPLICATE_WINDOW)
    return Q(scan_status=discovery.QUEUED) | Q(scan_status=discovery.RUNNING, start_scan_date__gte=cutoff)


def start_scan(ctx, data):
    """Start a profiled scan of one target: ``{target_id, profile_id, hosts?, external_ref?}``.

    With hosts, or a profile without discovery, the named hosts (the target itself when none are named) go through the stages without a bbot run;
    otherwise the target is discovered in the profile's mode first. A second request with the same ``external_ref`` answers the scan the first one
    started. A target that already has a scan queued or running is a 409 (``active_scan_id`` names it): two runs of one target only compete."""
    from cveFeed import discovery
    from startScan.models import ScanActivity, ScanHistory
    target_id = data.get('target_id')
    profile_id = data.get('profile_id')
    if target_id in (None, '') or profile_id in (None, ''):
        raise ApiError(400, 'missing field(s): target_id, profile_id')
    domain, project = _domain(ctx, target_id, write=True)
    profile = ScanProfile.objects.filter(id=profile_id).first()
    if profile is None:
        raise ApiError(404, 'profile not found', field='profile_id')
    ref = str(data.get('external_ref') or '').strip()[:120]
    if ref:
        previous = PentyScan.objects.filter(external_ref=ref, scan__domain=domain).select_related('scan__domain__project').order_by('-scan_id').first()
        if previous:
            return _scan(previous.scan), 200
    svc._refuse_excluded(project, domain)
    hosts = _clean_hosts(domain, data.get('hosts'))
    active = ScanHistory.objects.filter(_busy(), domain=domain).order_by('id').first()
    if active:
        raise ApiError(409, f'{domain.name} already has a scan queued or running (scan #{active.id})', active_scan_id=active.id)
    meta = dict(profile=profile, profile_name=profile.name, discovery=profile.discovery, checks=list(profile.checks or []),
                stages=catalog.stages_for(profile.checks or []), force=profile.force, external_ref=ref, created_by=ctx.user)
    if hosts or profile.discovery == catalog.DISCOVERY_NONE:
        hosts = hosts or [domain.name]
        engine = discovery.pick_engine()
        if engine is None:
            raise ApiError(503, 'no scan engine is configured')
        with transaction.atomic():
            scan = ScanHistory.objects.create(domain=domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=discovery.QUEUED,
                                              initiated_by=ctx.user, results_dir='/usr/src/scan_results', tasks=[discovery.HOST_PIPELINE_TASK])
            ScanActivity.objects.create(scan_of=scan, title='Penty: queued', name='penty_queued', time=timezone.now(), status=discovery.QUEUED)
            PentyScan.objects.create(scan=scan, hosts=hosts, **meta)
        from penty_api.tasks import penty_host_scan
        transaction.on_commit(lambda: penty_host_scan.delay(scan.id))
    else:
        # not inside a transaction: start_discovery queues the worker right after it saves the scan, and the worker must find the row. The
        # profile is read when the first stage after discovery runs, minutes later.
        scan = discovery.start_discovery(domain, profile.discovery, initiated_by=ctx.user)
        if PentyScan.objects.filter(scan=scan).exists() or scan.initiated_by_id != ctx.user.id or scan.scan_status != discovery.QUEUED:
            raise ApiError(409, f'{domain.name} already has a scan queued or running (scan #{scan.id})', active_scan_id=scan.id)
        PentyScan.objects.create(scan=scan, hosts=[], **meta)
    from cveFeed import activity
    activity.log('scan', f'Penty started "{profile.name}" on {domain.name} (scan #{scan.id})', project=project, scan_id=scan.id)
    scan = ScanHistory.objects.select_related('domain__project').get(id=scan.id)
    return _scan(scan), 201


def stop_scan(ctx, scan_id):
    scan = _scan_row(ctx, scan_id, write=True)
    if not svc._abort_scan(scan, ctx.user):
        raise ApiError(409, 'scan is not queued or running')
    scan.refresh_from_db()
    return _scan(scan)


def scan_activity(ctx, scan_id):
    from startScan.models import ScanActivity
    scan = _scan_row(ctx, scan_id)
    return [{'id': a.id, 'name': a.name, 'title': a.title, 'status': a.status, 'status_name': SCAN_STATUS_NAMES.get(a.status, str(a.status)),
             'time': _iso(a.time), 'error': a.error_message or ''}
            for a in ScanActivity.objects.filter(scan_of=scan).order_by('time', 'id')]


def target_scans(ctx, target_id, params):
    """The finished scans of one target newer than ``since_id`` (oldest first, at most 50): what Penty imports from cvENGINE's own
    monitoring. Each row says whether Penty started it (``penty``) and what it covered (``kind``: discovery of the whole target, or
    ``hosts`` / ``retest`` of some hosts, named in ``hosts``)."""
    from startScan.models import ScanHistory, Subdomain
    domain, _ = _domain(ctx, target_id)
    try:
        since = int(params.get('since_id') or 0)
    except (TypeError, ValueError):
        raise ApiError(400, 'since_id must be a number', field='since_id')
    rows = list(ScanHistory.objects.filter(domain=domain, id__gt=since, scan_status__in=(0, 2, 3)).select_related('domain__project')
                .order_by('id')[:50])
    penty_ids = set(PentyScan.objects.filter(scan_id__in=[r.id for r in rows]).values_list('scan_id', flat=True))
    out = []
    for scan in rows:
        row = _scan(scan, detail=False)
        tasks = scan.tasks or []
        row['kind'] = 'retest' if 'retest' in tasks else 'hosts' if 'host_pipeline' in tasks else 'discovery'
        row['penty'] = scan.id in penty_ids
        row['hosts'] = list(Subdomain.objects.filter(scan_history=scan).order_by('name').values_list('name', flat=True)[:500])
        out.append(row)
    return {'count': len(out), 'results': out}


# --- results ---------------------------------------------------------------------------------------------------------------------------

def _host(sub):
    from startScan.models import SubdomainTechnology
    techs = [{'name': (t.technology.name or '').split(':')[0], 'version': t.technology.version or None, 'category': t.technology.category or None,
              'source': t.source or None}
             for t in SubdomainTechnology.objects.filter(subdomain=sub).select_related('technology')]
    ips = []
    for ip in sub.ip_addresses.all():
        ports = [{'number': p.number, 'protocol': p.protocol or 'tcp', 'service': p.service_name or None, 'product': p.product or None,
                  'version': p.version or None, 'state': p.state or 'open'}
                 for p in ip.ports.all() if (p.state or 'open') == 'open']
        ips.append({'address': ip.address, 'is_cdn': bool(ip.is_cdn), 'is_private': bool(ip.is_private), 'ports': sorted(ports, key=lambda x: x['number'])})
    return {'id': sub.id, 'name': sub.name, 'http_url': sub.http_url, 'http_status': sub.http_status or None, 'title': sub.page_title,
            'webserver': sub.webserver, 'content_type': sub.content_type, 'cname': sub.cname, 'is_cdn': bool(sub.is_cdn), 'cdn_name': sub.cdn_name,
            'is_important': bool(sub.is_important), 'technologies': techs, 'waf': [w.name for w in sub.waf.all()], 'ip_addresses': ips}


def scan_hosts(ctx, scan_id, params):
    from startScan.models import Subdomain
    scan = _scan_row(ctx, scan_id)
    rows = Subdomain.objects.filter(scan_history=scan).prefetch_related('ip_addresses__ports', 'waf').order_by('name')
    return _paged(rows, params, _host)


def _cap(text, size=EXCERPT):
    if text is None:
        return None
    text = str(text)
    return text if len(text) <= size else text[:size] + '\n...[truncated]'


def _slug(text):
    return re.sub(r'[^a-z0-9._-]+', '-', str(text or '').strip().lower()).strip('-')[:120] or 'finding'


def _severity_of_cve(cve):
    if cve.cvss is not None:
        return 4 if cve.cvss >= 9 else 3 if cve.cvss >= 7 else 2 if cve.cvss >= 4 else 1 if cve.cvss > 0 else 0
    named = (cve.stated_severity or '').strip().lower()
    return {'critical': 4, 'high': 3, 'medium': 2, 'moderate': 2, 'low': 1, 'info': 0}.get(named, 2)


def _vulnerability(v):
    source = (v.source or 'nuclei').strip().lower()
    check = v.template_id if v.template_id and source == 'nuclei' else f'{source}:{_slug(v.template_id or v.name)}'
    return {'key': f'vulnerability:{v.id}', 'kind': 'vulnerability', 'id': v.id, 'check_id': check, 'source': source, 'name': v.name,
            'severity': max(0, min(4, v.severity if v.severity is not None else 0)), 'host': v.subdomain.name if v.subdomain_id else None,
            'port': v.port, 'url': v.http_url, 'protocol': v.type, 'matcher_name': v.matcher_name,
            'cves': [c.name for c in v.cve_ids.all()], 'cwes': [c.name for c in v.cwe_ids.all()],
            'cvss_score': v.cvss_score, 'cvss_vector': v.cvss_metrics, 'description': v.description, 'impact': v.impact,
            'remediation': v.remediation, 'references': [r.url for r in v.references.all()], 'tags': [t.name for t in v.tags.all()],
            'request': _cap(v.request), 'response': _cap(v.response), 'curl': _cap(v.curl_command, 8192),
            'heat': None, 'kev': None, 'exploit': None, 'product': None, 'version': None, 'evidence': None,
            'remediation_status': v.remediation_status, 'open': bool(v.open_status), 'first_seen': _iso(v.discovered_date)}


def _match(m):
    from cveFeed.threat import match_heat
    cve = m.cve_entry
    try:
        heat = match_heat(m)
    except Exception:  # noqa: BLE001 - the heat is extra; a match without one is still a finding
        heat = None
    refs = [r if isinstance(r, str) else (r or {}).get('url') for r in (cve.references or [])]
    product = ' '.join(filter(None, [m.matched_product, m.matched_version]))
    return {'key': f'match:{m.id}', 'kind': 'match', 'id': m.id, 'check_id': cve.cve_id, 'source': f'cve-{m.source or "match"}',
            'name': f'{cve.cve_id}: {cve.title}'[:500] if cve.title else f'{cve.cve_id} in {product or "a detected product"}',
            'severity': _severity_of_cve(cve), 'host': m.subdomain.name if m.subdomain_id else None,
            'port': (m.evidence or {}).get('port'), 'url': (m.evidence or {}).get('url'), 'protocol': None, 'matcher_name': None,
            'cves': [cve.cve_id], 'cwes': [], 'cvss_score': cve.cvss, 'cvss_vector': cve.cvss_vector or None,
            'description': cve.summary or cve.original_description or cve.title, 'impact': None, 'remediation': None,
            'references': [r for r in refs if r][:50], 'tags': [t for t in ('kev' if cve.kev else None, 'exploit' if cve.exploit_db else None) if t],
            'request': None, 'response': None, 'curl': None,
            'heat': heat, 'kev': bool(cve.kev), 'exploit': bool(cve.exploit_db), 'product': m.matched_product or None,
            'version': m.matched_version or None, 'version_in_range': m.version_in_range, 'ai_verdict': m.ai_verdict or None,
            'template_result': m.template_result or None, 'evidence': m.evidence or {},
            'remediation_status': m.remediation_status, 'open': m.ai_verdict != 'not_affected', 'first_seen': _iso(m.created_at)}


def _hygiene_row(f):
    return {'key': f'hygiene:{f.id}', 'kind': 'hygiene', 'id': f.id, 'check_id': f'hygiene:{f.check_name}', 'source': 'hygiene', 'name': f.title,
            'severity': max(0, min(4, f.severity or 0)), 'host': f.host, 'port': (f.evidence or {}).get('port'), 'url': None, 'protocol': None,
            'matcher_name': None, 'cves': [], 'cwes': [], 'cvss_score': None, 'cvss_vector': None, 'description': f.detail, 'impact': None,
            'remediation': None, 'references': [], 'tags': [f.check_name], 'request': None, 'response': None, 'curl': None,
            'heat': None, 'kev': None, 'exploit': None, 'product': None, 'version': None, 'evidence': f.evidence or {},
            'remediation_status': f.remediation_status, 'open': f.status == 'open', 'first_seen': _iso(f.first_seen)}


SECRET_SEVERITY_FLOOR = {'S': 3, 'P': 1, 'I': 0}  # server secret, publishable (browser) key, identifier


def _secret_row(secret, occurrence):
    """One exposed secret as a finding of the host it was seen on. Its identity is the secret itself (cvENGINE's fingerprint of the value),
    never the value: the same key on the same host is one finding however many pages serve it."""
    from cveFeed.secrets_catalog import QUIET_STATUSES
    access = secret.access or {}
    level = access.get('level') or ''
    severity = max(0, min(4, secret.severity or SECRET_SEVERITY_FLOOR.get(secret.klass, 1)))
    what = secret.provider or secret.kind
    parts = [f'{what} credential exposed ({secret.masked})']
    if secret.validation_outcome:
        parts.append(f'validation: {secret.validation_outcome}')
    if level:
        parts.append(f'access: {level}')
    if secret.severity_basis:
        parts.append(secret.severity_basis)
    return {'key': f'secret:{secret.id}', 'kind': 'secret', 'id': secret.id, 'check_id': f'secret:{secret.kind}:{secret.fingerprint[:16]}',
            'source': 'secrets', 'name': f'Exposed {what} credential', 'severity': severity, 'host': occurrence.host or None,
            'port': None, 'url': occurrence.url, 'protocol': 'secret', 'matcher_name': None, 'cves': [], 'cwes': ['CWE-798'],
            'cvss_score': None, 'cvss_vector': None, 'description': '. '.join(parts) + '.', 'impact': None,
            'remediation': 'Revoke the credential at its provider, issue a new one and remove it from the pages and scripts that serve it.',
            'references': [], 'tags': [t for t in ('secret', secret.provider, f'klass:{secret.klass}', secret.status, level and f'access:{level}') if t],
            'request': None, 'response': None, 'curl': None, 'heat': None, 'kev': None, 'exploit': None, 'product': None, 'version': None,
            'evidence': {'masked': secret.masked, 'status': secret.status, 'validation': secret.validation_outcome, 'access': access,
                         'occurrences': secret.occurrence_count},
            'remediation_status': ('false_positive' if secret.status == 'false_positive' else
                                   'accepted_risk' if secret.status in ('accepted', 'public_by_design') else 'open'),
            'open': secret.status not in QUIET_STATUSES and secret.remediation_status != 'false_positive',
            'first_seen': _iso(secret.first_seen)}


def _route_row(route):
    """A web route that answers without sign-in and is an admin path or serves sensitive data (cvENGINE's own triage rule)."""
    sensitive = route.sensitive or {}
    exposing = route.sensitive_score > 0
    kinds = ', '.join(sorted(str(k) for k in sensitive.keys())[:6]) if isinstance(sensitive, dict) else ''
    name = f'Sensitive data served without sign-in: {route.path}' if exposing else f'Admin route open without sign-in: {route.path}'
    return {'key': f'route:{route.id}', 'kind': 'route', 'id': route.id,
            'check_id': 'route:sensitive-data' if exposing else 'route:open-admin', 'source': 'route', 'name': name[:500],
            'severity': 3 if exposing else 2, 'host': route.host, 'port': None, 'url': route.url, 'protocol': 'http', 'matcher_name': None,
            'cves': [], 'cwes': ['CWE-306'] if not exposing else ['CWE-200'], 'cvss_score': None, 'cvss_vector': None,
            'description': (f'{route.url} answered HTTP {route.http_status} without authentication'
                            + (f' and served: {kinds}' if kinds else '') + (f' (page title: {route.title})' if route.title else '') + '.'),
            'impact': None, 'remediation': 'Put the route behind authentication or remove it from the public site.', 'references': [],
            'tags': [t for t in ('route', 'sensitive' if exposing else 'admin') if t], 'request': None, 'response': None, 'curl': None,
            'heat': None, 'kev': None, 'exploit': None, 'product': None, 'version': None,
            'evidence': {'auth_state': route.auth_state, 'http_status': route.http_status, 'sensitive': sensitive, 'title': route.title},
            'remediation_status': None, 'open': route.retired_at is None, 'first_seen': _iso(route.first_seen)}


def _path(row):
    from cveFeed import slow_web
    return {'host': row.host, 'scheme': row.scheme, 'port': row.port, 'path': row.path,
            'url': f'{row.scheme}://{slow_web.authority(row.host, row.port, row.scheme)}{row.path}', 'status': row.status, 'title': row.title,
            'length': row.length, 'location': row.location, 'server': row.server, 'source': row.source,
            'first_seen': _iso(row.first_seen), 'last_seen': _iso(row.last_seen)}


def scan_paths(ctx, scan_id, params):
    """The directories and files the directory scan of this scan found answering (``penty_api.dirscan``), by host and path (paged)."""
    from penty_api.models import DiscoveredPath
    scan = _scan_row(ctx, scan_id)
    return _paged(DiscoveredPath.objects.filter(last_scan=scan).order_by('host', 'path'), params, _path)


def scan_findings(ctx, scan_id, params):
    """Every finding of the hosts this scan covered, one shape for all kinds: the scanner findings stored on the scan, the CVE matches of its
    hosts, the open hygiene findings of those hosts, the exposed secrets seen on them and the open web routes (an admin path or sensitive
    data without sign-in) this scan checked. ``kind`` narrows to one of vulnerability, match, hygiene, secret, route."""
    from cveFeed.models import CVEMatch, HygieneFinding
    from startScan.models import Subdomain, Vulnerability
    scan = _scan_row(ctx, scan_id)
    kinds = {str(params.get('kind') or '').strip()} - {''} or {'vulnerability', 'match', 'hygiene', 'secret', 'route'}
    rows = []
    if 'vulnerability' in kinds:
        rows += [_vulnerability(v) for v in Vulnerability.objects.filter(scan_history=scan).select_related('subdomain')
                 .prefetch_related('cve_ids', 'cwe_ids', 'tags', 'references').order_by('id')]
    if 'match' in kinds:
        rows += [_match(m) for m in CVEMatch.objects.filter(subdomain__scan_history=scan).select_related('cve_entry', 'subdomain').order_by('id')]
    if 'hygiene' in kinds:
        names = list(Subdomain.objects.filter(scan_history=scan).values_list('name', flat=True)) + [scan.domain.name]
        rows += [_hygiene_row(f) for f in HygieneFinding.objects.filter(domain=scan.domain, host__in=names, status='open').order_by('id')]
    if 'secret' in kinds or 'route' in kinds:
        from django.db.models import Q
        names = set(Subdomain.objects.filter(scan_history=scan).values_list('name', flat=True)) | {scan.domain.name}
        since = scan.start_scan_date
    if 'secret' in kinds:
        from cveFeed.models import SecretOccurrence
        seen = {}
        occurrences = SecretOccurrence.objects.filter(project_id=scan.domain.project_id, retired_at__isnull=True).filter(
            Q(scan=scan) | Q(host__in=names, last_seen__gte=since)).select_related('finding').order_by('id')
        for o in occurrences:
            seen.setdefault((o.finding_id, o.host), o)  # one finding per secret and host
        rows += [_secret_row(o.finding, o) for o in seen.values()]
    if 'route' in kinds:
        from cveFeed.models import RouteAuth
        from cveFeed.triage import ADMIN_PATH
        routes = RouteAuth.objects.filter(project_id=scan.domain.project_id, domain=scan.domain, host__in=names, auth_state='open',
                                          checked_at__gte=since).filter(Q(sensitive_score__gt=0) | Q(path__iregex=ADMIN_PATH.pattern)).order_by('id')
        rows += [_route_row(r) for r in routes]
    return _paged(rows, params, lambda r: r)


# --- finding status and retest ---------------------------------------------------------------------------------------------------------

def _finding_project(kind, finding_id):
    from cveFeed.models import CVEMatch, HygieneFinding
    from startScan.models import Vulnerability
    if kind == 'match':
        row = CVEMatch.objects.filter(id=finding_id).select_related('subdomain__target_domain__project').first()
        project = row.subdomain.target_domain.project if row and row.subdomain_id and row.subdomain.target_domain_id else None
    elif kind == 'vulnerability':
        row = Vulnerability.objects.filter(id=finding_id).select_related('target_domain__project').first()
        project = row.target_domain.project if row and row.target_domain_id else None
    elif kind == 'hygiene':
        row = HygieneFinding.objects.filter(id=finding_id).select_related('domain__project').first()
        project = row.domain.project if row else None
    elif kind == 'secret':
        from cveFeed.models import SecretFinding
        row = SecretFinding.objects.filter(id=finding_id).select_related('project').first()
        project = row.project if row else None
    else:
        raise ApiError(400, 'kind must be match, vulnerability, hygiene or secret (a web route has no remediation workflow)')
    if project is None:
        raise ApiError(404, 'finding not found')
    return project


def set_finding_status(ctx, data):
    """``{items: [{kind, id}], status, note}``: the remediation status of each finding (Penty's triage decision, written one way). Each item
    answers on its own; one that fails never stops the rest."""
    items = data.get('items')
    status = str(data.get('status') or '').strip()
    if not isinstance(items, list) or not items:
        raise ApiError(400, 'items must be a non-empty list of {kind, id}')
    if len(items) > 500:
        raise ApiError(400, 'at most 500 items per request')
    if status not in REMEDIATION_STATUSES:
        raise ApiError(400, f'status must be one of {", ".join(REMEDIATION_STATUSES)}')
    note = str(data.get('note') or '')[:2000] or None
    results = []
    for item in items:
        kind = str((item or {}).get('kind') or '')
        try:
            finding_id = int((item or {}).get('id'))
            project = _finding_project(kind, finding_id)
            if kind == 'secret':  # a secret has its own lifecycle: a false positive is one, accepted risk is "accepted", open is unverified
                from agentapi import secrets_api
                secrets_api.set_secret_status(ctx, project.slug, finding_id, {
                    'status': {'false_positive': 'false_positive', 'accepted_risk': 'accepted'}.get(status, 'unverified'), 'note': note})
            else:
                svc.update_finding_status(ctx, project.slug, kind, finding_id, status=status, note=note)
            results.append({'kind': kind, 'id': finding_id, 'ok': True})
        except (TypeError, ValueError):
            results.append({'kind': kind, 'id': (item or {}).get('id'), 'ok': False, 'error': 'id must be a number'})
        except ApiError as exc:
            results.append({'kind': kind, 'id': (item or {}).get('id'), 'ok': False, 'error': exc.message})
    return {'updated': sum(1 for r in results if r['ok']), 'results': results}


def get_retest(ctx, kind, finding_id):
    project = _finding_project(kind, int(finding_id))
    return svc.get_finding_retest(ctx, project.slug, kind, int(finding_id))


def start_retest(ctx, kind, finding_id):
    """Retest one finding: it is marked fixed first when it is not (cvENGINE retests only fixed findings), then its proving check runs again."""
    project = _finding_project(kind, int(finding_id))
    current = svc.get_finding_retest(ctx, project.slug, kind, int(finding_id))
    if current['status'] != 'fixed':
        svc.update_finding_status(ctx, project.slug, kind, int(finding_id), status='fixed', note='Retest requested from Penty')
    return svc.start_finding_retest(ctx, project.slug, kind, int(finding_id))


# ----------------------------------------------------------------------------- Nessus (Penty "Nessus Scan")

NESSUS_REACH_CACHE = 'penty:nessus:reachable'


def _nessus_reachable(row):
    """Whether the Nessus server answers at all (its unauthenticated /server/status), asked at most once a minute. Nothing here logs in."""
    from django.core.cache import cache
    if not row.base_url:
        return None
    cached = cache.get(NESSUS_REACH_CACHE)
    if cached is not None and cached.get('url') == row.base_url:
        return cached['ok']
    import requests
    try:
        response = requests.get(row.base_url.rstrip('/') + '/server/status', verify=row.verify_tls, timeout=5)
        ok = response.status_code < 500
    except Exception:  # noqa: BLE001 - unreachable is the answer
        ok = False
    try:
        cache.set(NESSUS_REACH_CACHE, {'url': row.base_url, 'ok': ok}, 60)
    except Exception:  # noqa: BLE001
        pass
    return ok


def nessus_status(ctx):
    """Whether Penty can start Nessus scans: switched on and configured, reachable, the policy scans use, and the queue."""
    from cveFeed import nessus_scan
    from cveFeed.models import NessusRun
    row = nessus_scan.settings()
    configured = bool(row.base_url and row.username and row.password)
    running = NessusRun.objects.filter(status='running').order_by('id').first()
    waiting = NessusRun.objects.filter(status__in=('queued', 'running'), unreachable_since__isnull=False).order_by('unreachable_since').first()
    return {
        'enabled': bool(row.enabled), 'configured': configured,
        'reachable': _nessus_reachable(row) if configured else None,
        'unreachable_since': _iso(waiting.unreachable_since) if waiting else None,
        'policy': {'id': row.policy_id, 'name': row.policy_name} if row.policy_id else None,
        'max_hours': row.max_hours,
        'running_run_id': running.pk if running else None,
        'queued_count': NessusRun.objects.filter(status='queued').count(),
    }


def update_status(ctx):
    """What Penty shows its administrators about this server's own updates (read only; approving stays in cvENGINE's Settings > Updates):
    the installed commit and template release, the tracked repository and branch, whether a newer commit waits for approval, and the
    updater's phase."""
    from cveFeed import updater
    from cveFeed.models import UpdateSettings
    row = UpdateSettings.current()
    installed = updater.installed_sha()
    available = bool(row.enabled and row.latest_sha and row.latest_sha != installed and (row.behind_by or 0) > 0
                     and row.latest_sha != row.dismissed_sha)
    try:
        from cvengine_scanner import template_index
        templates = template_index.load().get('nuclei_templates') or ''
    except Exception:  # noqa: BLE001 - the library is part of the image; a broken one says nothing here
        templates = ''
    phase = updater.shown_phase()
    return {
        'installed_sha': installed, 'templates_release': templates,
        'repo': row.repo, 'branch': row.branch, 'mode': updater.read_mode(),
        'available': available,
        'latest': {'sha': row.latest_sha, 'message': row.latest_message[:300], 'date': _iso(row.latest_date), 'url': row.latest_url,
                   'behind_by': row.behind_by} if available else None,
        'approved_sha': row.approved_sha or None, 'approval_pending': updater.approval_pending(),
        'phase': phase.get('phase'), 'phase_detail': (phase.get('detail') or '')[:300],
        'last_checked_at': _iso(row.last_checked_at), 'last_error': row.last_error[:300] or None,
    }


def _nessus_run(run):
    from cveFeed import nessus_scan
    data = nessus_scan.serialize_run(run)
    summary = run.summary or {}
    data.update({
        'target_id': run.target_id, 'external_ref': run.external_ref,
        'queue_position': nessus_scan.queue_position(run),
        'partial': bool(run.report_partial or summary.get('partial') or summary.get('stopped_at_budget')),
        'report_available': bool(run.report_gz), 'report_size': run.report_size,
        'unreachable_since': _iso(run.unreachable_since), 'direct': run.direct,
        'targets': list((run.hosts or {}).keys()),
    })
    return data


def _nessus_row(ctx, run_id, write=False):
    """The Nessus run with this id when the caller can see its project (404 otherwise)."""
    from cveFeed.models import NessusRun
    run = NessusRun.objects.filter(id=run_id).select_related('project', 'requested_by').first()
    if run is None:
        raise ApiError(404, 'Nessus scan not found')
    try:
        svc.get_one_project(ctx, run.project.slug, write=write)
    except ApiError as exc:
        if exc.status == 404:
            raise ApiError(404, 'Nessus scan not found')
        raise
    return run


def start_nessus_scan(ctx, data):
    """Queue one Nessus scan of a target as it is: ``{target_id, hosts?, external_ref?}``. No inventory or Recon is needed: the target
    itself (a domain, an address, a CIDR or a range), or the named entries inside it, go to Nessus, which resolves and discovers by
    itself. What stays checked per entry: the project's access, the org's exclusions and this server, a bug bounty scope, and public
    addresses only. 201 with the run, ``rejected`` and ``warnings``; 200 with the run an earlier request with the same
    ``external_ref`` started; 400 for an entry outside the target; 409 when Nessus is off; 422 when nothing passes."""
    from cveFeed import nessus_scan
    target_id = data.get('target_id')
    if target_id in (None, ''):
        raise ApiError(400, 'missing field(s): target_id')
    domain, project = _domain(ctx, target_id, write=True)
    svc._refuse_excluded(project, domain)
    try:
        entries = nessus_scan.clean_direct_hosts(domain, data.get('hosts'))
    except ValueError as exc:
        raise ApiError(400, str(exc), field='hosts') from exc
    ref = str(data.get('external_ref') or '').strip()[:120]
    try:
        run, created, rejected, warnings = nessus_scan.request_direct(project, domain, entries, user=ctx.user, external_ref=ref)
    except nessus_scan.NothingToScan as exc:
        raise ApiError(422, exc.message, rejected=exc.rejected) from exc
    except nessus_scan.NessusError as exc:
        raise ApiError(409, exc.message) from exc
    if created:
        from cveFeed import activity
        activity.log('scan', f'Penty started a Nessus scan of {", ".join(list(run.hosts)[:4])} (run #{run.pk})', project=project, nessus_run=run.pk)
    run = type(run).objects.select_related('project', 'requested_by').get(pk=run.pk)
    return {**_nessus_run(run), 'rejected': rejected, 'warnings': warnings}, 201 if created else 200


def find_nessus_scans(ctx, params):
    """The Nessus runs started with ``external_ref`` (newest first), limited to what the caller can see."""
    from cveFeed.models import NessusRun
    ref = str(params.get('external_ref') or '').strip()
    if not ref:
        raise ApiError(400, 'external_ref is required')
    allowed = svc._allowed_ids(ctx.user)
    rows = NessusRun.objects.filter(external_ref=ref).select_related('project', 'requested_by').order_by('-id')
    if allowed is not None:
        rows = rows.filter(project_id__in=list(allowed))
    rows = list(rows[:50])
    return {'count': len(rows), 'results': [_nessus_run(r) for r in rows]}


def get_nessus_scan(ctx, run_id):
    return _nessus_run(_nessus_row(ctx, run_id))


def stop_nessus_scan(ctx, run_id):
    from cveFeed import nessus_scan
    run = _nessus_row(ctx, run_id, write=True)
    if run.status not in ('queued', 'running'):
        raise ApiError(409, 'Nessus scan is not queued or running')
    nessus_scan.stop_run(run, actor=ctx.user, reason='Stopped from Penty')
    run.refresh_from_db()
    return _nessus_run(run)


def nessus_report(ctx, run_id):
    """The raw .nessus report of a finished run (``X-Penty-Partial: 1`` when the scan did not complete); 404 when none is kept."""
    from django.http import HttpResponse
    from cveFeed import nessus_scan
    run = _nessus_row(ctx, run_id)
    data = nessus_scan.report_bytes(run)
    if data is None:
        raise ApiError(404, 'no report is kept for this Nessus scan')
    response = HttpResponse(data, content_type='application/xml')
    response['Content-Disposition'] = f'attachment; filename="nessus-run-{run.pk}.nessus"'
    response['X-Penty-Partial'] = '1' if run.report_partial else '0'
    return response
