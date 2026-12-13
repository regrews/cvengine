"""Directory scan (Penty integration, fork): recursive wordlist content discovery on the web hosts of a Penty scan whose profile has the
``dirscan`` family.

The requests are a Sentinel's ``subdir_probe`` tasks (``cvengine_scanner.probes.subdir``), the same anonymous paced GETs the subdirectory application
sweep makes: GET only, no body, no cookie, no credential, redirects never followed, every request under the task's scope policy, and a host whose
edge answers with a challenge is left alone for the rest of its task. This module only picks the hosts and the paths and keeps what answered:

* the hosts are the scan's own web hosts (``route_auth.web_bases``), minus the excluded, archived or unscannable ones and, unless
  ``PENTY_DIRSCAN_SKIP_CDN=0``, the ones behind a CDN (a CDN flag on the host or an address, or a CDN technology such as Cloudflare): asking a
  shared edge thousands of paths gets the scanner's address blocked and says nothing about the origin; names that are one site (same
  addresses, same front page: shared hosting's ``mail.``/``ftp.``/``webmail.`` aliases) are asked once (``PENTY_DIRSCAN_SAME_SITE_ONCE``);
* two wordlists, directories (``data/dirscan_dirs.txt``) and files (``data/dirscan_files.txt``), most valuable first. The root is asked the first
  ``PENTY_DIRSCAN_DIR_WORDS`` directories and ``PENTY_DIRSCAN_FILE_WORDS`` files; every directory found (``is_directory``) is asked again, one level
  down, with the first ``PENTY_DIRSCAN_SUB_DIR_WORDS`` / ``PENTY_DIRSCAN_SUB_FILE_WORDS`` of them, down to ``PENTY_DIRSCAN_DEPTH`` levels and at most
  ``PENTY_DIRSCAN_MAX_RECURSE`` directories per host and level. A path longer than the contract's 60 characters is not asked;
* the paths go in chunks of the contract's 100, one host per task, the hosts interleaved, so the tasks of a level run side by side
  (``CVENGINE_STAGE_PARALLEL``) at ``PENTY_DIRSCAN_GAP`` seconds between two requests of a task;
* an answer counts when its status is one of ``THERE`` and it is not the server's answer to a path nobody serves (the task's baseline, and the
  host's stored front page): the soft-404 rule of ``subdir_apps.is_catch_all``; nor a clean-URL rewrite (``is_rewrite``: ``/x.html`` -> ``/x``), nor a case fix
  (``is_case_redirect``: ``/Backup`` -> ``/backup``),
  nor a directory's catch-all answer (``drop_catch_all``).

Each path found is a ``DiscoveredPath`` row of the target (one per host, scheme, port and path), refreshed when a later scan sees it again;
Penty reads the rows a scan saw through ``GET /api/v1/penty/scans/<id>/paths``."""
import contextlib
import logging
import os
from collections import Counter, defaultdict
from functools import lru_cache
from urllib.parse import urlsplit

from django.utils import timezone

logger = logging.getLogger(__name__)

KIND = 'subdir_probe'
DATA_DIR = os.path.join(os.path.dirname(__file__), 'data')
DIRS_FILE = os.path.join(DATA_DIR, 'dirscan_dirs.txt')
FILES_FILE = os.path.join(DATA_DIR, 'dirscan_files.txt')
MAX_PATH = 60  # the contract's bound (subdir_probe.paths items maxLength)
PATHS_PER_TASK = 100  # the contract's bound (subdir_probe.paths maxItems)
BASELINE_REQUESTS = 3  # the Sentinel's baseline, robots.txt and sitemap.xml
LEAD_REQUESTS = 10  # the directories robots.txt and sitemap.xml name (the Sentinel's MAX_LEADS)
MAX_REQUESTS = 150  # the contract's bound per host and task
THERE = (200, 301, 302, 401, 403)
# Sized after a real run (8 hosts, ~8 hours at 3000/1000/500/300/10): the most valuable words come first, so the tail cost far more than it found.
DEFAULTS = {'PENTY_DIRSCAN_DIR_WORDS': 2000, 'PENTY_DIRSCAN_FILE_WORDS': 700, 'PENTY_DIRSCAN_SUB_DIR_WORDS': 400,
            'PENTY_DIRSCAN_SUB_FILE_WORDS': 200, 'PENTY_DIRSCAN_DEPTH': 2, 'PENTY_DIRSCAN_MAX_RECURSE': 6}
DEFAULT_GAP = 0.5
DIRECTORY_STATUSES = (200, 403)  # a directory that serves something, or one that exists and refuses a listing
MIN_PAGE_LENGTH = 256  # a 200 with no title and a smaller body is a status or health answer (/healthz: "ok"), not a directory's page
CDN_MARKERS = ('cloudflare', 'akamai', 'fastly', 'cloudfront', 'incapsula', 'imperva', 'sucuri', 'edgecast', 'stackpath', 'azure front door',
               'azure cdn', 'cdn77', 'bunnycdn', 'keycdn', 'limelight', 'netlify edge', 'vercel edge')


def _env_int(name, default, low, high):
    try:
        return min(high, max(low, int(os.environ.get(name, default))))
    except ValueError:
        return default


def _env_float(name, default, low, high):
    try:
        return min(high, max(low, float(os.environ.get(name, default))))
    except ValueError:
        return default


def setting(name):
    high = 10 if name == 'PENTY_DIRSCAN_DEPTH' else 100000
    return _env_int(name, DEFAULTS[name], 1, high)


def gap():
    return _env_float('PENTY_DIRSCAN_GAP', DEFAULT_GAP, 0.2, 60.0)


def same_site_once():
    """Ask hosts that are one site (same addresses, same front page) only once; ``PENTY_DIRSCAN_SAME_SITE_ONCE=0`` asks every name."""
    return str(os.environ.get('PENTY_DIRSCAN_SAME_SITE_ONCE', '1')).strip().lower() not in ('0', 'false', 'no', 'off')


def skip_cdn():
    return str(os.environ.get('PENTY_DIRSCAN_SKIP_CDN', '1')).strip().lower() not in ('0', 'false', 'no', 'off', '')


def asked(path):
    """Whether the Sentinel takes ``path`` (it refuses a whole task over one it does not): its plain-path rule, no ``..``, within the length bound."""
    from cvengine_scanner.probes import subdir
    return len(path) <= MAX_PATH and bool(subdir._PLAIN_PATH.fullmatch(path)) and '..' not in path


@lru_cache(maxsize=2)
def _read(path):
    words, seen = [], set()
    with open(path, encoding='utf-8') as f:
        for line in f:
            word = line.strip()
            if word and not word.startswith('#') and word not in seen and asked(word):
                seen.add(word)
                words.append(word)
    return tuple(words)


def words(level=0):
    """``(directories, files)`` asked at ``level`` (0: the root), most valuable first."""
    if level == 0:
        return list(_read(DIRS_FILE)[:setting('PENTY_DIRSCAN_DIR_WORDS')]), list(_read(FILES_FILE)[:setting('PENTY_DIRSCAN_FILE_WORDS')])
    return list(_read(DIRS_FILE)[:setting('PENTY_DIRSCAN_SUB_DIR_WORDS')]), list(_read(FILES_FILE)[:setting('PENTY_DIRSCAN_SUB_FILE_WORDS')])


def paths_under(prefix, level):
    """The paths asked under directory ``prefix`` ('' for the root, else ``/admin``), directories first, each once."""
    dirs, files = words(level)
    out = []
    for word in dirs + files:
        path = prefix.rstrip('/') + word
        if asked(path):
            out.append(path)
    return list(dict.fromkeys(out))


def chunks_of(paths, size=PATHS_PER_TASK):
    return [paths[i:i + size] for i in range(0, len(paths), size)]


def is_directory(row):
    """Whether a found path is a directory worth asking into: no extension on its last segment, and it serves a page (200 with a title or at
    least ``MIN_PAGE_LENGTH`` bytes), refuses a listing (403) or redirects to itself with a trailing slash."""
    path = row['path'].rstrip('/')
    last = path.rsplit('/', 1)[-1]
    if not last or '.' in last:
        return False
    if row['status'] == 200:
        return bool(row['title']) or row['length'] >= MIN_PAGE_LENGTH
    if row['status'] in DIRECTORY_STATUSES:
        return True
    if row['status'] in (301, 302):
        target = urlsplit(row['location'] or '').path
        return target.endswith('/') and target.rstrip('/') == path
    return False


# ----------------------------------------------------------------------------- hosts

def behind_cdn(sub):
    """Whether a prefetched Subdomain (``ip_addresses``, ``technologies``) answers from a CDN edge rather than its own server."""
    if getattr(sub, 'is_cdn', False) or (getattr(sub, 'cdn_name', '') or '').strip():
        return True
    if any(ip.is_cdn for ip in sub.ip_addresses.all()):
        return True
    names = ' '.join((t.name or '').lower() for t in sub.technologies.all())
    return any(marker in names for marker in CDN_MARKERS)


def scan_hosts(scan):
    """``(hosts, skipped)``: the web hosts of ``scan`` to ask (``[{'name', 'scheme', 'port', 'sub'}]``, one base per host, 443 first) and the
    names left out with why (``{name: reason}``)."""
    from cveFeed import exclusions, route_auth
    from cveFeed.archive_rediscovery import archived_names
    from startScan.models import Subdomain
    from targetApp.target_types import scannable_hosts
    project_id = scan.domain.project_id
    banned = exclusions.excluded_names(project_id) | archived_names(project_id) if project_id else set()
    hosts, skipped, seen = [], {}, set()
    rows = (Subdomain.objects.filter(scan_history=scan).prefetch_related('ip_addresses__ports', 'technologies').order_by('name'))
    for sub in rows:
        name = (sub.name or '').strip().lower().rstrip('.')
        if not name or name in seen:
            continue
        seen.add(name)
        bases = route_auth.web_bases(sub, limit=1)
        if not bases:
            continue  # no web service: nothing to ask
        if name in banned:
            skipped[name] = 'excluded or archived'
            continue
        if skip_cdn() and behind_cdn(sub):
            skipped[name] = 'behind a CDN'
            continue
        if not scannable_hosts([name], resolver=lambda _name: False, project=project_id):
            skipped[name] = 'not a scannable host'
            continue
        parts = urlsplit(bases[0])
        hosts.append({'name': name, 'scheme': parts.scheme, 'port': parts.port or (443 if parts.scheme == 'https' else 80), 'sub': sub})
    if same_site_once():
        hosts = _one_per_site(hosts, skipped, project_id, scan.domain.name)
    return hosts, skipped


def site_key(sub, root):
    """What makes two names one site: the same addresses and the same front page (status, title, size, redirect). Shared hosting answers
    a domain's ``mail.``, ``ftp.``, ``webmail.``, ``pop.`` and ``smtp.`` names with the same site, so its paths would be asked five times.
    None when either is unknown: such a host is never merged."""
    ips = frozenset(ip.address for ip in sub.ip_addresses.all() if ip.address)
    if not ips or root is None:
        return None
    return ips, root.get('status'), root.get('title'), root.get('length'), urlsplit(root.get('location') or '').path


def _one_per_site(hosts, skipped, project_id, apex):
    """Keeps one host per site: the apex, then ``www.``, then the first name; the others are left out as 'same site as ...'."""
    apex = (apex or '').lower().rstrip('.')

    def preference(host):
        name = host['name']
        return (0 if name == apex else 1 if name == f'www.{apex}' else 2, name)

    kept, sites = [], {}
    for host in sorted(hosts, key=preference):
        key = site_key(host['sub'], _root(project_id, host['name']))
        if key is not None and key in sites:
            skipped[host['name']] = f'same site as {sites[key]}'
            continue
        if key is not None:
            sites[key] = host['name']
        kept.append(host)
    return kept


def _root(project_id, name):
    from cveFeed import subdir_apps
    root = subdir_apps._root_fingerprint(project_id, name) if project_id else None
    return None if root is None else {**root, 'location': (root.get('location') or '')[:200]}


def task_target(project_id, host, paths, root=None):
    """The ``subdir_probe`` target asking one host ``paths`` (a chunk of the wordlist)."""
    from cveFeed import probe_scope
    item = {'id': 'h0', 'name': host['name'], 'scheme': host['scheme'], 'port': host['port']}
    if root is not None:
        item['root'] = root
    return {'hosts': [item], 'paths': list(paths), 'max_requests': min(MAX_REQUESTS, len(paths) + BASELINE_REQUESTS + LEAD_REQUESTS),
            'gap': gap(), 'scope': probe_scope.for_subdirs(project_id, [host['name']])}


# ----------------------------------------------------------------------------- what answered

def is_rewrite(path, status, location):
    """Whether an answer is the server's clean-URL rewrite rather than something at ``path``: a redirect to the same path without its
    extension (``/login.html`` -> ``/login``), which such a server answers for any name."""
    if status not in (301, 302, 307, 308) or not location:
        return False
    head, _, last = path.rstrip('/').rpartition('/')
    if '.' not in last:
        return False
    stem = head + '/' + last.rsplit('.', 1)[0]
    return urlsplit(location).path.rstrip('/') == stem


def is_case_redirect(path, status, location):
    """Whether an answer only fixes the case of the path (``/Backup`` -> ``/backup``): a server that lower-cases every URL redirects any
    capitalised word of the list there, so it says nothing about ``path``; the lower-case word is asked on its own."""
    if status not in (301, 302, 307, 308) or not location:
        return False
    target = urlsplit(location).path.rstrip('/')
    asked_path = path.rstrip('/')
    return target != asked_path and target.lower() == asked_path.lower()


def found_paths(report, root=None):
    """``[{'path', 'source', 'status', 'title', 'length', 'location', 'server'}]``: the answers of one host's report that are something there,
    not the server's catch-all answer."""
    from cveFeed import subdir_apps
    baselines = [report.get('baseline'), root]
    out = []
    for answer in report.get('answers') or []:
        fp = answer.get('fingerprint') or {}
        status = int(fp.get('status') or 0)
        if (status not in THERE or subdir_apps.is_catch_all(fp, baselines) or is_rewrite(answer['path'], status, fp.get('location'))
                or is_case_redirect(answer['path'], status, fp.get('location'))):
            continue
        out.append({'path': answer['path'][:500], 'source': (answer.get('source') or '')[:20], 'status': int(fp['status']),
                    'title': (fp.get('title') or '')[:200], 'length': int(fp.get('length') or 0), 'location': (fp.get('location') or '')[:500],
                    'server': (fp.get('server') or '')[:60]})
    return out


CATCH_ALL_MIN = 5  # a directory's answer counts as its catch-all when at least this many paths
CATCH_ALL_SHARE = 0.3  # and at least this share of the paths asked under it give exactly that answer


def parent_of(path):
    """The directory a path sits in ('' for the root): ``/api/docs`` -> ``/api``."""
    return path.rstrip('/').rsplit('/', 1)[0]


def _signature(row):
    return row['status'], row['length'], urlsplit(row['location'] or '').path, row['title']


def drop_catch_all(rows, asked_count):
    """``(kept, dropped)``: the rows minus the ones that are a directory's catch-all answer (an API that answers 401 to every path under
    ``/api``, a single-page application that serves its shell for every route): the same status, size, redirect and title for at least
    ``CATCH_ALL_MIN`` paths and ``CATCH_ALL_SHARE`` of the paths asked in that directory (``asked_count``: {directory: paths asked}). The
    task's baseline only knows the root's 404."""
    groups = defaultdict(list)
    for row in rows:
        groups[(parent_of(row['path']), _signature(row))].append(row)
    catch_all = defaultdict(set)  # directory -> the answer signatures it gives to any path under it
    for (parent, sig), members in groups.items():
        if len(members) >= CATCH_ALL_MIN and len(members) >= CATCH_ALL_SHARE * max(1, asked_count.get(parent, 0)):
            catch_all[parent].add(sig)

    def ancestors(path):
        parent = parent_of(path)
        while True:
            yield parent
            if not parent:
                return
            parent = parent_of(parent)

    kept, dropped = [], 0
    for row in rows:  # a directory's catch-all covers every path below it, however deep (/api/META-INF/MANIFEST.MF under /api)
        sig = _signature(row)
        if any(sig in catch_all.get(d, ()) for d in ancestors(row['path'])):
            dropped += 1
        else:
            kept.append(row)
    return kept, dropped


def store(scan, host, rows, now=None):
    """Upsert the paths found on ``host``; returns how many rows were new for the target."""
    from penty_api.models import DiscoveredPath
    now = now or timezone.now()
    new = 0
    for row in rows:
        obj, created = DiscoveredPath.objects.update_or_create(
            domain_id=scan.domain_id, host=host['name'], scheme=host['scheme'], port=host['port'], path=row['path'],
            defaults={'project_id': scan.domain.project_id, 'last_scan': scan, 'status': row['status'], 'title': row['title'],
                      'length': row['length'], 'location': row['location'], 'server': row['server'], 'source': row['source'], 'last_seen': now},
            create_defaults={'project_id': scan.domain.project_id, 'last_scan': scan, 'status': row['status'], 'title': row['title'],
                             'length': row['length'], 'location': row['location'], 'server': row['server'], 'source': row['source'],
                             'first_seen': now, 'last_seen': now})
        new += int(created)
    return new


# ----------------------------------------------------------------------------- the stage

def run_for_scan(scan_id, dispatch=None):
    """The ``dir_scan`` stage, level by level: the root of every host, then the directories each level found. ``dispatch(project, kind, chunks,
    prepare=, scan=)`` replaces ``sentinel_dispatch.dispatch_many`` (tests). Raises ``ScannerUnavailable`` when no Sentinel can take the work (the
    caller reports the stage as waiting)."""
    from agentapi import sentinel_dispatch
    from cveFeed import activity
    from startScan.models import ScanHistory
    scan = ScanHistory.objects.select_related('domain__project').get(pk=scan_id)
    project = scan.domain.project
    hosts, skipped = scan_hosts(scan)
    summary = {'hosts': len(hosts), 'skipped': len(skipped), 'requests_planned': 0, 'levels': 0, 'found': 0, 'new': 0, 'directories': 0,
               'catch_all': 0, 'challenged': 0, 'busy': 0}
    left_out = (f'; {len(skipped)} left out (' + ', '.join(f'{n}: {r}' for n, r in list(skipped.items())[:5]) + ')') if skipped else ''
    if not hosts or project is None:
        activity.log('run_check', f'Directory scan of {scan.domain.name}: no web host to ask{left_out}', project=scan.domain.project_id, scan_id=scan.id)
        return summary
    roots = {h['name']: _root(project.pk, h['name']) for h in hosts}
    run = dispatch or sentinel_dispatch.dispatch_many
    stopped = set()  # hosts an edge challenged or that answered busy: not asked again in this scan
    found = {h['name']: {} for h in hosts}  # name -> {path: row}: what answered, minus the catch-all answers known so far
    answered = {h['name']: {} for h in hosts}  # name -> {path: row}: every answer
    asked = {h['name']: Counter() for h in hosts}  # name -> {directory: paths asked in it}
    frontier = {h['name']: [''] for h in hosts}  # name -> directory prefixes to ask at this level
    recursed = {h['name']: set() for h in hosts}
    for level in range(setting('PENTY_DIRSCAN_DEPTH')):
        jobs = []  # (host index, paths chunk)
        per_host = []
        for hi, host in enumerate(hosts):
            if host['name'] in stopped:
                per_host.append([])
                continue
            paths = []
            for prefix in frontier[host['name']]:
                paths += [p for p in paths_under(prefix, level) if p not in answered[host['name']]]
            per_host.append(chunks_of(list(dict.fromkeys(paths))))
        width = max((len(c) for c in per_host), default=0)
        for ci in range(width):  # interleaved: chunk 1 of every host, then chunk 2 ...
            for hi, chunks in enumerate(per_host):
                if ci < len(chunks):
                    jobs.append((hi, chunks[ci]))
        if not jobs:
            break
        summary['levels'] += 1
        summary['requests_planned'] += sum(len(c) for _, c in jobs)

        def prepare(chunk, jobs=jobs):
            hi, paths = jobs[chunk[0]]
            host = hosts[hi]
            return task_target(project.pk, host, paths, roots[host['name']]), []

        # a chunk names its host and first path: a StageRun keys its task group by the chunks, so two levels never share a group
        chunks = [[i, hosts[hi]['name'], paths[0]] for i, (hi, paths) in enumerate(jobs)]
        with contextlib.closing(run(project, KIND, chunks, prepare=prepare, scan=scan, labeler=lambda c: c[1])) as results:
            for index, result in results:
                if not result:
                    continue
                host = hosts[jobs[index][0]]
                for report in result.get('hosts') or []:
                    state = report.get('state')
                    if state in ('challenged', 'busy') and host['name'] not in stopped:
                        stopped.add(host['name'])
                        summary['challenged' if state == 'challenged' else 'busy'] += 1
                    for row in found_paths(report, roots[host['name']]):
                        answered[host['name']][row['path']] = row
        for hi, host in enumerate(hosts):
            asked[host['name']].update(parent_of(p) for c in per_host[hi] for p in c)
            # what counts as found so far (a directory's catch-all only shows once enough of it was asked): the next level's directories
            kept, _ = drop_catch_all(list(answered[host['name']].values()), asked[host['name']])
            found[host['name']] = {row['path']: row for row in kept}
        cap = setting('PENTY_DIRSCAN_MAX_RECURSE')
        for host in hosts:
            name = host['name']
            dirs = sorted(p.rstrip('/') for p, row in found[name].items() if is_directory(row) and p.rstrip('/') not in recursed[name])
            dirs = [d for d in dirs if d.count('/') == level + 1][:cap]  # the directories this level found, one level deeper each time
            recursed[name].update(dirs)
            frontier[name] = dirs
    for host in hosts:  # stored once every level is in: a catch-all a deeper level revealed also clears the shallower answers
        kept, dropped = drop_catch_all(list(answered[host['name']].values()), asked[host['name']])
        summary['catch_all'] += dropped
        found[host['name']] = {row['path']: row for row in kept}
        if kept:
            summary['new'] += store(scan, host, kept)
    summary['found'] = sum(len(v) for v in found.values())
    summary['directories'] = sum(len(v) for v in recursed.values())
    activity.log('run_check', f'Directory scan of {scan.domain.name}: {len(hosts)} host(s), {summary["levels"]} level(s), '
                 f'{summary["found"]} paths found ({summary["new"]} new, {summary["directories"]} directories asked into)'
                 + (f', {summary["catch_all"]} catch-all answers dropped' if summary['catch_all'] else '')
                 + (f', {summary["challenged"]} challenged by an edge' if summary['challenged'] else '')
                 + (f', {summary["busy"]} answered busy' if summary['busy'] else '') + left_out,
                 project=project.pk, scan_id=scan.id)
    return summary
