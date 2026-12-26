"""The ``/api/v1/penty/`` routes, added to ``agentapi.rest.ROUTES``: same token auth, read-only rule, error shape and call log as the rest of
the API. A handler is ``fn(request, ctx, **path_kwargs)`` and answers a dict, a list, or ``(data, status)``."""
import json

from agentapi.services import ApiError
from penty_api import checks
from penty_api import services as penty

P = 'penty/'


def _body(request):
    try:
        data = json.loads(request.body or b'{}')
    except (json.JSONDecodeError, RecursionError):
        raise ApiError(400, 'body must be valid JSON')
    if not isinstance(data, dict):
        raise ApiError(400, 'body must be a JSON object')
    return data


def _create_project(r, c, **_):
    project, created = penty.create_project(c, _body(r).get('name'))
    return project, 201 if created else 200


def _create_target(r, c, **_):
    body = _body(r)
    target, created = penty.create_target(c, body.get('project_slug'), body.get('name'), body.get('description') or '',
                                          body.get('discovery_mode') or 'manual')
    return target, 201 if created else 200


ROUTES = [
    ('GET', P + r'updates', 'Penty: this server\'s own update state (installed commit and template release, an update waiting for approval, '
                            'the updater phase); read only, approving stays in Settings > Updates', lambda r, c, **k: penty.update_status(c)),
    ('GET', P + r'nessus', 'Penty: whether Nessus scans can be started (switched on, configured, reachable, policy, queue)',
     lambda r, c, **k: penty.nessus_status(c)),
    ('GET', P + r'nessus-scans', 'Penty: the Nessus scans started with ?external_ref=', lambda r, c, **k: penty.find_nessus_scans(c, r.GET)),
    ('POST', P + r'nessus-scans', 'Penty: queue one Nessus scan of a target as it is (domain, address, CIDR or range; no inventory needed), or of named '
                                  'entries inside it; body {target_id, hosts?, external_ref?}', lambda r, c, **k: penty.start_nessus_scan(c, _body(r))),
    ('GET', P + r'nessus-scans/(?P<run_id>\d+)', 'Penty: one Nessus scan with its queue position and progress',
     lambda r, c, run_id, **k: penty.get_nessus_scan(c, int(run_id))),
    ('POST', P + r'nessus-scans/(?P<run_id>\d+)/stop', 'Penty: stop a queued or running Nessus scan',
     lambda r, c, run_id, **k: penty.stop_nessus_scan(c, int(run_id))),
    ('GET', P + r'nessus-scans/(?P<run_id>\d+)/report', 'Penty: the raw .nessus report of a finished Nessus scan (X-Penty-Partial: 1 when partial)',
     lambda r, c, run_id, **k: penty.nessus_report(c, int(run_id))),
    ('GET', P + r'health', 'Penty: integration health (database, scanner liveness, active scans, version)', lambda r, c, **k: penty.health(c)),
    ('GET', P + r'projects', 'Penty: projects visible to the token', lambda r, c, **k: penty.list_projects(c)),
    ('POST', P + r'projects', 'Penty: the project with this name in the caller\'s organization, created when missing; body {name}', _create_project),
    ('POST', P + r'targets', 'Penty: a target in a project, created when missing and never scanned by this call; body {project_slug, name, '
                             'description, discovery_mode: manual|passive|standard|deep}', _create_target),
    ('GET', P + r'targets/(?P<target_id>\d+)', 'Penty: one target', lambda r, c, target_id, **k: penty.get_target(c, int(target_id))),
    ('POST', P + r'targets/(?P<target_id>\d+)/discovery-mode', 'Penty: set the discovery mode cvENGINE scans the target in on its own (manual: '
                                                              'never); body {discovery_mode}',
     lambda r, c, target_id, **k: penty.set_target_discovery_mode(c, int(target_id), _body(r).get('discovery_mode'))),
    ('GET', P + r'targets/(?P<target_id>\d+)/scans', 'Penty: finished scans of a target newer than ?since_id= (cvENGINE\'s own monitoring '
                                                     'included), oldest first', lambda r, c, target_id, **k: penty.target_scans(c, int(target_id), r.GET)),
    ('GET', P + r'checks', 'Penty: the check families a scan profile chooses from', lambda r, c, **k: checks.catalog()),
    ('GET', P + r'profiles', 'Penty: scan profiles', lambda r, c, **k: penty.list_profiles(c)),
    ('POST', P + r'profiles', 'Penty: create a scan profile; body {name, description, discovery: none|passive|standard|deep, checks: [...], force, '
                              'system_key}', lambda r, c, **k: penty.create_profile(c, _body(r))),
    ('GET', P + r'profiles/(?P<profile_id>\d+)', 'Penty: one scan profile', lambda r, c, profile_id, **k: penty.get_profile(c, int(profile_id))),
    ('PUT', P + r'profiles/(?P<profile_id>\d+)', 'Penty: change a scan profile (scans already started keep the profile they started with)',
     lambda r, c, profile_id, **k: penty.update_profile(c, int(profile_id), _body(r))),
    ('DELETE', P + r'profiles/(?P<profile_id>\d+)', 'Penty: delete a scan profile',
     lambda r, c, profile_id, **k: penty.delete_profile(c, int(profile_id))),
    ('GET', P + r'scans', 'Penty: the scans started with ?external_ref=', lambda r, c, **k: penty.find_scans(c, r.GET)),
    ('POST', P + r'scans', 'Penty: start a profiled scan; body {target_id, profile_id, hosts?, external_ref?}',
     lambda r, c, **k: penty.start_scan(c, _body(r))),
    ('GET', P + r'scans/(?P<scan_id>\d+)', 'Penty: one scan with its progress and counts', lambda r, c, scan_id, **k: penty.get_scan(c, int(scan_id))),
    ('POST', P + r'scans/(?P<scan_id>\d+)/stop', 'Penty: stop a queued or running scan', lambda r, c, scan_id, **k: penty.stop_scan(c, int(scan_id))),
    ('GET', P + r'scans/(?P<scan_id>\d+)/activity', 'Penty: the stages of a scan', lambda r, c, scan_id, **k: penty.scan_activity(c, int(scan_id))),
    ('GET', P + r'scans/(?P<scan_id>\d+)/hosts', 'Penty: the hosts a scan recorded, with addresses, open ports and technologies (paged)',
     lambda r, c, scan_id, **k: penty.scan_hosts(c, int(scan_id), r.GET)),
    ('GET', P + r'scans/(?P<scan_id>\d+)/paths', 'Penty: the directories and files the directory scan of a scan found (paged)',
     lambda r, c, scan_id, **k: penty.scan_paths(c, int(scan_id), r.GET)),
    ('GET', P + r'scans/(?P<scan_id>\d+)/findings', 'Penty: every finding of the hosts a scan covered, in one shape (paged; ?kind=)',
     lambda r, c, scan_id, **k: penty.scan_findings(c, int(scan_id), r.GET)),
    ('POST', P + r'findings/status', 'Penty: set the remediation status of findings; body {items: [{kind, id}], status, note}',
     lambda r, c, **k: penty.set_finding_status(c, _body(r))),
    ('GET', P + r'findings/(?P<kind>match|vulnerability|hygiene)/(?P<finding_id>\d+)/retest', 'Penty: the retest state of a finding',
     lambda r, c, kind, finding_id, **k: penty.get_retest(c, kind, finding_id)),
    ('POST', P + r'findings/(?P<kind>match|vulnerability|hygiene)/(?P<finding_id>\d+)/retest', 'Penty: retest a finding now (marked fixed first '
                                                                                                'when it is not)',
     lambda r, c, kind, finding_id, **k: penty.start_retest(c, kind, finding_id)),
]
