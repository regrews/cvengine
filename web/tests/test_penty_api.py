"""Penty integration (fork): scan profiles, profiled scans, the stage gate and the /api/v1/penty/ result shapes."""
from unittest import mock

from django.contrib.auth.models import User
from django.test import TestCase
from django.utils import timezone

from agentapi.auth import create_token
from cveFeed.models import CVEEntry, CVEMatch, HygieneFinding
from dashboard.models import Org, OrgMembership, Project, ProjectMembership
from penty_api import checks, dirscan, stage_gate
from penty_api.models import DiscoveredPath, PentyScan, ScanProfile
from scanEngine.models import EngineType
from startScan.models import IpAddress, Port, ScanHistory, Subdomain, Technology, Vulnerability
from targetApp.models import Domain
from tests.test_agentapi import call

API = '/api/v1/penty/'


class PentyApiTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        now = timezone.now()
        cls.org = Org.objects.create(name='CyberWhiz', slug='cyberwhiz')
        other = Org.objects.create(name='Other', slug='other')
        cls.project = Project.objects.create(name='Client A', slug='client-a', insert_date=now, org=cls.org)
        cls.foreign = Project.objects.create(name='Foreign', slug='foreign', insert_date=now, org=other)
        cls.domain = Domain.objects.create(name='example.com', project=cls.project, insert_date=now, discovery_mode='manual')
        cls.foreign_domain = Domain.objects.create(name='foreign.example', project=cls.foreign, insert_date=now)
        EngineType.objects.create(engine_name='default', yaml_configuration='x', default_engine=True)
        cls.admin = User.objects.create_user('penty-service', password='x')
        OrgMembership.objects.create(user=cls.admin, org=cls.org, role='admin')
        cls.member = User.objects.create_user('member', password='x')
        ProjectMembership.objects.create(user=cls.member, project=cls.project, role='user')
        _, cls.token = create_token(cls.admin, 'penty')
        _, cls.member_token = create_token(cls.member, 'member')
        _, cls.read_only = create_token(cls.admin, 'ro', read_only=True)

    # --- update state (the fork's approval-gated upstream sync, docs/PENTY-UPSTREAM-SYNC.md) ----------------------------------------------

    def test_update_state_says_when_a_newer_commit_waits_and_never_approves(self):
        from unittest import mock
        from cveFeed.models import UpdateSettings
        row = UpdateSettings.current()
        row.repo, row.branch = 'regrews/cvengine', 'feat/penty-api'
        row.latest_sha, row.latest_message, row.behind_by = 'b' * 40, 'Merge upstream cvENGINE v1.5.6 into the Penty fork', 3
        row.save()
        with mock.patch('cveFeed.updater.installed_sha', return_value='a' * 40):
            status, data = call(self.read_only, 'GET', API + 'updates')
        self.assertEqual(status, 200)
        self.assertTrue(data['available'])
        self.assertEqual((data['repo'], data['branch'], data['latest']['behind_by']), ('regrews/cvengine', 'feat/penty-api', 3))
        self.assertIn('v1.5.6', data['latest']['message'])
        self.assertTrue(data['templates_release'].startswith('v'))
        self.assertFalse(data['approval_pending'])
        self.assertEqual(UpdateSettings.current().approved_sha, '')  # reading never approves
        with mock.patch('cveFeed.updater.installed_sha', return_value='b' * 40):
            self.assertFalse(call(self.token, 'GET', API + 'updates')[1]['available'])
        row.dismissed_sha = 'b' * 40
        row.save()
        with mock.patch('cveFeed.updater.installed_sha', return_value='a' * 40):
            self.assertFalse(call(self.token, 'GET', API + 'updates')[1]['available'])

    # --- profiles ---------------------------------------------------------------------------------------------------------------------

    def test_system_profiles_are_seeded(self):
        status, data = call(self.token, 'GET', API + 'profiles')
        self.assertEqual(status, 200)
        keys = {p['system_key']: p for p in data}
        self.assertEqual(set(keys), set(checks.SYSTEM_PROFILES))
        self.assertEqual(keys['port_scan']['discovery'], 'none')
        self.assertIn('nmap_scan', keys['port_scan']['stages'])
        self.assertNotIn('nuclei_targeted_scan', keys['port_scan']['stages'])

    def test_profile_crud_and_validation(self):
        status, created = call(self.token, 'POST', API + 'profiles', {'name': 'TLS only', 'discovery': 'none', 'checks': ['hygiene']})
        self.assertEqual(status, 201)
        self.assertEqual(created['checks'], ['hygiene'])
        status, err = call(self.token, 'POST', API + 'profiles', {'name': 'Bad', 'discovery': 'none', 'checks': ['nope']})
        self.assertEqual(status, 400)
        self.assertEqual(err['field'], 'checks')
        status, err = call(self.token, 'POST', API + 'profiles', {'name': 'tls ONLY', 'checks': []})
        self.assertEqual(status, 409)
        status, updated = call(self.token, 'PUT', API + f'profiles/{created["id"]}', {'checks': ['hygiene', 'ports']})
        self.assertEqual(status, 200)
        self.assertEqual(updated['checks'], ['ports', 'hygiene'])  # catalog order
        self.assertEqual(call(self.token, 'DELETE', API + f'profiles/{created["id"]}')[0], 200)
        self.assertEqual(call(self.token, 'GET', API + f'profiles/{created["id"]}')[0], 404)

    def test_system_key_create_is_idempotent(self):
        status, data = call(self.token, 'POST', API + 'profiles', {'name': 'Port Scan', 'system_key': 'port_scan', 'discovery': 'none',
                                                                   'checks': ['ports', 'web']})
        self.assertEqual(status, 200)
        self.assertEqual(ScanProfile.objects.filter(system_key='port_scan').count(), 1)
        self.assertEqual(data['checks'], ['ports', 'web'])

    def test_profiles_need_an_org_admin_and_a_writing_token(self):
        self.assertEqual(call(self.member_token, 'POST', API + 'profiles', {'name': 'X', 'checks': []})[0], 403)
        self.assertEqual(call(self.read_only, 'POST', API + 'profiles', {'name': 'X', 'checks': []})[0], 403)

    # --- projects and targets ---------------------------------------------------------------------------------------------------------

    def test_project_is_created_once(self):
        status, first = call(self.token, 'POST', API + 'projects', {'name': 'Client B'})
        self.assertEqual(status, 201)
        status, again = call(self.token, 'POST', API + 'projects', {'name': 'client b'})
        self.assertEqual(status, 200)
        self.assertEqual(first['slug'], again['slug'])
        self.assertEqual(Project.objects.get(slug=first['slug']).org, self.org)
        self.assertEqual(call(self.member_token, 'POST', API + 'projects', {'name': 'Client C'})[0], 403)

    def test_target_is_created_without_a_scan(self):
        status, target = call(self.token, 'POST', API + 'targets', {'project_slug': 'client-a', 'name': 'Shop.Example.org.'})
        self.assertEqual(status, 201)
        self.assertEqual(target['name'], 'shop.example.org')
        self.assertEqual(target['discovery_mode'], 'manual')
        self.assertFalse(ScanHistory.objects.filter(domain_id=target['id']).exists())
        self.assertEqual(call(self.token, 'POST', API + 'targets', {'project_slug': 'client-a', 'name': 'shop.example.org'})[0], 200)

    def test_discovery_mode_can_be_raised_to_standard_by_an_org_admin(self):
        status, target = call(self.token, 'POST', API + f'targets/{self.domain.id}/discovery-mode', {'discovery_mode': 'standard'})
        self.assertEqual((status, target['discovery_mode']), (200, 'standard'))
        status, err = call(self.token, 'POST', API + f'targets/{self.domain.id}/discovery-mode', {'discovery_mode': 'deep'})
        self.assertEqual(status, 403)
        self.assertEqual(call(self.token, 'POST', API + f'targets/{self.domain.id}/discovery-mode', {'discovery_mode': 'manual'})[0], 200)
        # a project member who is not an organization admin may lower it, never raise it
        self.assertEqual(call(self.member_token, 'POST', API + f'targets/{self.domain.id}/discovery-mode', {'discovery_mode': 'passive'})[0], 403)
        from dashboard.models import AuditLog
        self.assertTrue(AuditLog.objects.filter(action='target.discovery_mode', detail__via='penty').exists())

    def test_foreign_target_is_not_found(self):
        self.assertEqual(call(self.token, 'GET', API + f'targets/{self.foreign_domain.id}')[0], 404)

    # --- scans ------------------------------------------------------------------------------------------------------------------------

    def _profile(self, key):
        return ScanProfile.objects.get(system_key=key)

    def test_host_scan_is_queued_with_the_profile_snapshot(self):
        with mock.patch('penty_api.tasks.penty_host_scan.delay') as delay, self.captureOnCommitCallbacks(execute=True):
            status, scan = call(self.token, 'POST', API + 'scans', {'target_id': self.domain.id, 'profile_id': self._profile('port_scan').id,
                                                                     'hosts': ['www.example.com', 'WWW.example.com'], 'external_ref': 'run-1'})
        self.assertEqual(status, 201)
        delay.assert_called_once_with(scan['id'])
        self.assertEqual(scan['status_name'], 'queued')
        self.assertEqual(scan['hosts'], ['www.example.com'])
        self.assertEqual(scan['profile']['name'], 'Port Scan')
        meta = PentyScan.objects.get(scan_id=scan['id'])
        self.assertIn('nmap_scan', meta.stages)
        # the same reference answers the same scan
        status, again = call(self.token, 'POST', API + 'scans', {'target_id': self.domain.id, 'profile_id': self._profile('port_scan').id,
                                                                  'external_ref': 'run-1'})
        self.assertEqual((status, again['id']), (200, scan['id']))
        status, found = call(self.token, 'GET', API + 'scans?external_ref=run-1')
        self.assertEqual([s['id'] for s in found['results']], [scan['id']])

    def test_busy_target_is_a_conflict(self):
        engine = EngineType.objects.first()
        busy = ScanHistory.objects.create(domain=self.domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=-1)
        status, err = call(self.token, 'POST', API + 'scans', {'target_id': self.domain.id, 'profile_id': self._profile('nuclei').id})
        self.assertEqual(status, 409)
        self.assertEqual(err['active_scan_id'], busy.id)

    def test_hosts_must_be_under_the_target(self):
        status, err = call(self.token, 'POST', API + 'scans', {'target_id': self.domain.id, 'profile_id': self._profile('nuclei').id,
                                                                'hosts': ['evil.org']})
        self.assertEqual(status, 400)
        self.assertEqual(err['field'], 'hosts')

    def test_discovery_profile_starts_a_discovery(self):
        with mock.patch('cveFeed.tasks.run_bbot_discovery.delay') as delay:
            status, scan = call(self.token, 'POST', API + 'scans', {'target_id': self.domain.id, 'profile_id': self._profile('recon').id})
        self.assertEqual(status, 201)
        delay.assert_called_once()
        self.assertEqual(scan['kind'], 'discovery')
        self.assertEqual(PentyScan.objects.get(scan_id=scan['id']).discovery, 'standard')
        self.domain.refresh_from_db()
        self.assertEqual(self.domain.discovery_mode, 'manual')  # a Penty scan never changes how cvENGINE scans the target on its own

    def test_stop(self):
        with mock.patch('penty_api.tasks.penty_host_scan.delay'):
            _, scan = call(self.token, 'POST', API + 'scans', {'target_id': self.domain.id, 'profile_id': self._profile('nuclei').id})
        status, stopped = call(self.token, 'POST', API + f'scans/{scan["id"]}/stop')
        self.assertEqual((status, stopped['status_name']), (200, 'aborted'))
        self.assertEqual(call(self.token, 'POST', API + f'scans/{scan["id"]}/stop')[0], 409)

    # --- stage gate -------------------------------------------------------------------------------------------------------------------

    def test_stage_gate(self):
        engine = EngineType.objects.first()
        plain = ScanHistory.objects.create(domain=self.domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=1)
        self.assertIsNone(stage_gate.skip_reason(plain.id, 'wpscan'))  # an unprofiled scan runs everything
        self.assertFalse(stage_gate.forced(plain.id))
        profiled = ScanHistory.objects.create(domain=self.domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=1)
        PentyScan.objects.create(scan=profiled, profile_name='Port Scan', stages=checks.stages_for(['ports']))
        self.assertIsNone(stage_gate.skip_reason(profiled.id, 'nmap_scan'))
        self.assertIsNone(stage_gate.skip_reason(profiled.id, 'cve_correlation'))
        self.assertIn('Port Scan', stage_gate.skip_reason(profiled.id, 'wpscan'))
        self.assertTrue(stage_gate.forced(profiled.id))

    def test_host_hygiene_follows_the_profile(self):
        engine = EngineType.objects.first()
        plain = ScanHistory.objects.create(domain=self.domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=1)
        self.assertFalse(stage_gate.host_hygiene(plain.id))  # cvENGINE's own scans keep the background sweep of the target
        ports = ScanHistory.objects.create(domain=self.domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=1)
        PentyScan.objects.create(scan=ports, profile_name='Port Scan', stages=checks.stages_for(['ports']))
        self.assertFalse(stage_gate.host_hygiene(ports.id))
        full = ScanHistory.objects.create(domain=self.domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=1)
        PentyScan.objects.create(scan=full, profile_name='Full Scan', stages=checks.stages_for(['ports', 'hygiene']))
        self.assertTrue(stage_gate.host_hygiene(full.id))

    def test_a_penty_host_scan_checks_the_hygiene_of_its_hosts(self):
        from cveFeed import discovery
        with mock.patch('penty_api.tasks.penty_host_scan.delay'), self.captureOnCommitCallbacks(execute=True):
            _, scan = call(self.token, 'POST', API + 'scans', {'target_id': self.domain.id, 'profile_id': self._profile('full').id,
                                                               'hosts': ['www.example.com'], 'external_ref': 'run-hyg'})
        with mock.patch('cveFeed.discovery._run_stages', return_value={'status': 2}) as stages, mock.patch('cvengine.tasks.persist_bbot_result'):
            discovery.run_host_pipeline(self.domain.id, ['www.example.com'], resolver=lambda names: {(n, '93.184.216.34') for n in names},
                                        by_person=True, scan_id=scan['id'])
        stages.assert_called_once()
        self.assertEqual(stages.call_args.kwargs['hygiene_host'], ['www.example.com'])

    def test_skipped_stage_is_recorded_and_returns_its_fallback(self):
        from cveFeed.discovery import _stage
        from startScan.models import ScanActivity
        engine = EngineType.objects.first()
        scan = ScanHistory.objects.create(domain=self.domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=1)
        PentyScan.objects.create(scan=scan, profile_name='Port Scan', stages=checks.stages_for(['ports']))
        ran = mock.Mock(return_value={'sites': 1})
        result = _stage(scan, 'WordPress detection and scan', 'wpscan', ran, fallback={'sites': 0})
        ran.assert_not_called()
        self.assertEqual(result['sites'], 0)
        self.assertIn('skipped', result)
        self.assertTrue(ScanActivity.objects.filter(scan_of=scan, name='wpscan', title__endswith='(skipped)').exists())

    # --- results ----------------------------------------------------------------------------------------------------------------------

    def _scan_with_results(self):
        engine = EngineType.objects.first()
        scan = ScanHistory.objects.create(domain=self.domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=2)
        sub = Subdomain.objects.create(name='www.example.com', target_domain=self.domain, scan_history=scan, http_status=200, page_title='Home')
        ip = IpAddress.objects.create(address='203.0.113.9')
        sub.ip_addresses.add(ip)
        ip.ports.add(Port.objects.create(number=443, service_name='https', product='nginx', version='1.18.0'))
        Vulnerability.objects.create(scan_history=scan, subdomain=sub, target_domain=self.domain, name='Exposed panel', severity=2,
                                     template_id='exposed-panel', source='nuclei', http_url='https://www.example.com/admin', type='http')
        cve = CVEEntry.objects.create(cve_id='CVE-2099-7', cvss=9.8, kev=True, title='nginx bug')
        CVEMatch.objects.create(cve_entry=cve, subdomain=sub, scan_history=scan, matched_product='nginx', matched_version='1.18.0')
        HygieneFinding.objects.create(domain=self.domain, host='www.example.com', check_name='dmarc_missing', severity=2, title='No DMARC')
        return scan

    def test_scan_hosts_and_findings(self):
        scan = self._scan_with_results()
        status, hosts = call(self.token, 'GET', API + f'scans/{scan.id}/hosts')
        self.assertEqual(status, 200)
        host = hosts['results'][0]
        self.assertEqual(host['name'], 'www.example.com')
        self.assertEqual(host['ip_addresses'][0]['ports'][0]['product'], 'nginx')
        status, findings = call(self.token, 'GET', API + f'scans/{scan.id}/findings')
        self.assertEqual(status, 200)
        by_kind = {f['kind']: f for f in findings['results']}
        self.assertEqual(set(by_kind), {'vulnerability', 'match', 'hygiene'})
        self.assertEqual(by_kind['vulnerability']['check_id'], 'exposed-panel')
        self.assertEqual(by_kind['match']['severity'], 4)
        self.assertTrue(by_kind['match']['kev'])
        self.assertEqual(by_kind['hygiene']['check_id'], 'hygiene:dmarc_missing')
        status, only = call(self.token, 'GET', API + f'scans/{scan.id}/findings?kind=match')
        self.assertEqual([f['kind'] for f in only['results']], ['match'])

    def test_target_scans_list_finished_scans_with_their_kind(self):
        engine = EngineType.objects.first()
        own = ScanHistory.objects.create(domain=self.domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=2)
        Subdomain.objects.create(name='a.example.com', target_domain=self.domain, scan_history=own)
        retest = ScanHistory.objects.create(domain=self.domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=2,
                                            tasks=['host_pipeline', 'retest'])
        mine = ScanHistory.objects.create(domain=self.domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=2,
                                          tasks=['host_pipeline'])
        PentyScan.objects.create(scan=mine, profile_name='Port Scan')
        ScanHistory.objects.create(domain=self.domain, scan_type=engine, start_scan_date=timezone.now(), scan_status=1)  # still running
        status, data = call(self.token, 'GET', API + f'targets/{self.domain.id}/scans')
        self.assertEqual(status, 200)
        rows = {r['id']: r for r in data['results']}
        self.assertEqual(list(rows), [own.id, retest.id, mine.id])
        self.assertEqual((rows[own.id]['kind'], rows[own.id]['penty'], rows[own.id]['hosts']), ('discovery', False, ['a.example.com']))
        self.assertEqual(rows[retest.id]['kind'], 'retest')
        self.assertTrue(rows[mine.id]['penty'])
        _, later = call(self.token, 'GET', API + f'targets/{self.domain.id}/scans?since_id={retest.id}')
        self.assertEqual([r['id'] for r in later['results']], [mine.id])

    def test_secrets_and_routes_are_findings(self):
        from cveFeed.models import RouteAuth, SecretFinding, SecretOccurrence
        scan = self._scan_with_results()
        secret = SecretFinding.objects.create(project=self.project, domain=self.domain, fingerprint='f' * 64, provider='aws', kind='aws-access-key',
                                              klass='S', masked='AKIA…XYZ', severity=4, status='live', access={'level': 'admin'})
        SecretOccurrence.objects.create(finding=secret, project=self.project, domain=self.domain, scan=scan, host='www.example.com',
                                        url='https://www.example.com/app.js', source='kingfisher', rule_id='aws')
        SecretOccurrence.objects.create(finding=secret, project=self.project, domain=self.domain, scan=scan, host='www.example.com',
                                        url='https://www.example.com/other.js', source='kingfisher', rule_id='aws')
        RouteAuth.objects.create(project=self.project, domain=self.domain, host='www.example.com', url='https://www.example.com/admin',
                                 path='/admin', auth_state='open', http_status=200)
        RouteAuth.objects.create(project=self.project, domain=self.domain, host='www.example.com', url='https://www.example.com/login',
                                 path='/login', auth_state='login', http_status=200)
        status, data = call(self.token, 'GET', API + f'scans/{scan.id}/findings')
        self.assertEqual(status, 200)
        secrets = [f for f in data['results'] if f['kind'] == 'secret']
        self.assertEqual(len(secrets), 1)  # one finding per secret and host, however many pages serve it
        self.assertEqual(secrets[0]['severity'], 4)
        self.assertNotIn('AKIA', secrets[0]['check_id'])
        self.assertIn('access:admin', secrets[0]['tags'])
        routes = [f for f in data['results'] if f['kind'] == 'route']
        self.assertEqual([r['check_id'] for r in routes], ['route:open-admin'])
        status, out = call(self.token, 'POST', API + 'findings/status', {'items': [{'kind': 'secret', 'id': secret.id}], 'status': 'false_positive'})
        self.assertEqual(out['updated'], 1)
        secret.refresh_from_db()
        self.assertEqual(secret.status, 'false_positive')

    def test_finding_status_is_written_one_way(self):
        scan = self._scan_with_results()
        vuln = Vulnerability.objects.get(scan_history=scan)
        status, out = call(self.token, 'POST', API + 'findings/status', {'items': [{'kind': 'vulnerability', 'id': vuln.id},
                                                                                   {'kind': 'vulnerability', 'id': 999999}],
                                                                         'status': 'false_positive', 'note': 'Penty triage'})
        self.assertEqual(status, 200)
        self.assertEqual(out['updated'], 1)
        self.assertFalse(out['results'][1]['ok'])
        vuln.refresh_from_db()
        self.assertEqual(vuln.remediation_status, 'false_positive')


# --- directory scan ---------------------------------------------------------------------------------------------------------------------------

def _fp(status, title='', length=0, location=''):
    return {'status': status, 'title': title, 'length': length, 'location': location, 'server': 'nginx'}


class FakeSite:
    """A web server for the fake Sentinel: ``pages`` is {path: fingerprint}; every other path answers 404. Records what each task asked."""
    def __init__(self, pages, catch_all=None, under=None):
        self.pages, self.catch_all, self.asked, self.tasks = pages, catch_all, [], []
        self.under = under or {}  # {directory: fingerprint every other path under it answers}

    def dispatch(self, project, kind, chunks, prepare=None, scan=None, labeler=None):
        assert kind == 'subdir_probe'
        for index, chunk in enumerate(chunks):
            target, _ips = prepare(chunk)
            self.tasks.append(target)
            assert len(target['paths']) <= 100 and 10 <= target['max_requests'] <= 150 and target['gap'] >= 0.2
            host = target['hosts'][0]
            answers = []
            for path in target['paths']:
                self.asked.append((host['name'], path))
                fp = self.pages.get(path) or next((f for d, f in self.under.items() if path.startswith(d + '/')), None) or self.catch_all
                if fp is not None:
                    answers.append({'path': path, 'source': 'curated', 'fingerprint': fp, 'found': None})
            yield index, {'hosts': [{'id': host['id'], 'state': 'done', 'requests': len(target['paths']) + 3,
                                     'baseline': self.catch_all or _fp(404), 'probed': target['paths'], 'answers': answers}],
                          'touched': [host['name']], 'refused': []}


class DirectoryScanTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        now = timezone.now()
        cls.org = Org.objects.create(name='CyberWhiz', slug='cyberwhiz')
        cls.project = Project.objects.create(name='Client A', slug='client-a', insert_date=now, org=cls.org)
        cls.domain = Domain.objects.create(name='example.com', project=cls.project, insert_date=now, discovery_mode='manual')
        EngineType.objects.create(engine_name='default', yaml_configuration='x', default_engine=True)
        cls.admin = User.objects.create_user('penty-service', password='x')
        OrgMembership.objects.create(user=cls.admin, org=cls.org, role='admin')
        _, cls.token = create_token(cls.admin, 'penty')

    def _scan(self, checks_=('web', 'dirscan')):
        scan = ScanHistory.objects.create(domain=self.domain, scan_type=EngineType.objects.first(), start_scan_date=timezone.now(), scan_status=1)
        PentyScan.objects.create(scan=scan, profile_name='Deep Scan', stages=checks.stages_for(list(checks_)))
        return scan

    def _host(self, scan, name, techs=()):
        sub = Subdomain.objects.create(name=name, target_domain=self.domain, scan_history=scan, http_url=f'https://{name}')
        for tech in techs:
            sub.technologies.add(Technology.objects.get_or_create(name=tech)[0])
        return sub

    def test_deep_runs_dirscan_full_does_not(self):
        self.assertIn('dirscan', checks.SYSTEM_PROFILES['deep']['checks'])
        self.assertNotIn('dirscan', checks.SYSTEM_PROFILES['full']['checks'])
        self.assertIn('dirscan', ScanProfile.objects.get(system_key='deep').checks)  # the migration added it to the seeded profile
        self.assertNotIn('dirscan', ScanProfile.objects.get(system_key='full').checks)
        self.assertTrue(stage_gate.runs_dirscan(self._scan().id))
        self.assertFalse(stage_gate.runs_dirscan(self._scan(('web',)).id))
        plain = ScanHistory.objects.create(domain=self.domain, scan_type=EngineType.objects.first(), start_scan_date=timezone.now(), scan_status=1)
        self.assertFalse(stage_gate.runs_dirscan(plain.id))  # cvENGINE's own scans never run it

    def test_wordlists_are_split_and_every_path_is_one_the_sentinel_takes(self):
        dirs, files = dirscan.words(0)
        self.assertIn('/admin', dirs)
        self.assertIn('/backup.zip', files)
        self.assertFalse([d for d in dirs if '.' in d.rsplit('/', 1)[-1]])
        self.assertTrue(all(dirscan.asked(p) for p in dirs + files))
        self.assertFalse(dirscan.asked('/.env'))
        self.assertFalse(dirscan.asked('/' + 'a' * 60))
        sub_dirs, sub_files = dirscan.words(1)
        self.assertLessEqual(len(sub_dirs), dirscan.setting('PENTY_DIRSCAN_SUB_DIR_WORDS'))
        self.assertTrue(dirscan.paths_under('/admin', 1)[0].startswith('/admin/'))

    def test_is_directory(self):
        def row(path, status, location='', title='', length=0):
            return {'path': path, 'status': status, 'location': location, 'title': title, 'length': length}
        self.assertTrue(dirscan.is_directory(row('/admin', 301, 'https://example.com/admin/')))
        self.assertTrue(dirscan.is_directory(row('/uploads', 403)))
        self.assertTrue(dirscan.is_directory(row('/api', 200, title='API')))
        self.assertTrue(dirscan.is_directory(row('/docs', 200, length=4000)))
        self.assertFalse(dirscan.is_directory(row('/healthz', 200, length=2)))  # a health answer, not a directory's page
        self.assertFalse(dirscan.is_directory(row('/backup.zip', 200)))
        self.assertFalse(dirscan.is_directory(row('/login', 302, '/sso/start')))
        self.assertFalse(dirscan.is_directory(row('/secure', 401)))

    def test_recursive_scan_stores_paths_and_skips_cdn_hosts(self):
        scan = self._scan()
        self._host(scan, 'app.example.com', techs=('nginx',))
        self._host(scan, 'www.example.com', techs=('Cloudflare',))
        site = FakeSite({'/admin': _fp(301, location='/admin/'), '/backup.zip': _fp(200, length=1234),
                         '/admin/config.php': _fp(200, 'Config', 10), '/admin/logs': _fp(403)})
        with mock.patch.dict('os.environ', {'PENTY_DIRSCAN_DEPTH': '3'}):
            summary = dirscan.run_for_scan(scan.id, dispatch=site.dispatch)
        self.assertEqual(summary['hosts'], 1)
        self.assertEqual(summary['skipped'], 1)  # www is behind Cloudflare
        self.assertFalse([h for h, _ in site.asked if h == 'www.example.com'])
        stored = {r.path: r for r in DiscoveredPath.objects.filter(domain=self.domain)}
        self.assertEqual(set(stored), {'/admin', '/backup.zip', '/admin/config.php', '/admin/logs'})
        self.assertEqual(stored['/backup.zip'].length, 1234)
        self.assertEqual(stored['/admin/config.php'].last_scan_id, scan.id)
        asked = {p for _, p in site.asked}
        self.assertIn('/admin/backup.zip', asked)  # level 2: files under the directory found
        self.assertIn('/admin/logs/admin', asked)  # level 3: under /admin/logs (403, a directory)
        self.assertNotIn('/backup.zip/admin', asked)  # a file is never asked into
        self.assertEqual(summary['levels'], 3)
        status, page = call(self.token, 'GET', API + f'scans/{scan.id}/paths')
        self.assertEqual(status, 200)
        self.assertEqual(page['count'], 4)
        row = next(r for r in page['results'] if r['path'] == '/admin/config.php')
        self.assertEqual((row['url'], row['status'], row['title']), ('https://app.example.com/admin/config.php', 200, 'Config'))

    def test_catch_all_answers_are_not_paths(self):
        scan = self._scan()
        self._host(scan, 'spa.example.com')
        site = FakeSite({'/admin': _fp(200, 'Admin panel', 900)}, catch_all=_fp(200, 'My SPA', 5000))
        with mock.patch.dict('os.environ', {'PENTY_DIRSCAN_DEPTH': '1'}):
            dirscan.run_for_scan(scan.id, dispatch=site.dispatch)
        self.assertEqual(list(DiscoveredPath.objects.values_list('path', flat=True)), ['/admin'])

    def test_skip_cdn_can_be_turned_off(self):
        scan = self._scan()
        self._host(scan, 'www.example.com', techs=('Cloudflare',))
        with mock.patch.dict('os.environ', {'PENTY_DIRSCAN_SKIP_CDN': '0', 'PENTY_DIRSCAN_DEPTH': '1', 'PENTY_DIRSCAN_DIR_WORDS': '5',
                                            'PENTY_DIRSCAN_FILE_WORDS': '5'}):
            site = FakeSite({})
            summary = dirscan.run_for_scan(scan.id, dispatch=site.dispatch)
        self.assertEqual(summary['hosts'], 1)
        self.assertEqual(len(site.asked), 10)

    def test_is_rewrite(self):
        self.assertTrue(dirscan.is_rewrite('/login.html', 301, '/login'))
        self.assertTrue(dirscan.is_rewrite('/index.html', 308, 'https://example.com/index'))
        self.assertTrue(dirscan.is_rewrite('/healthz/readme.html', 301, '/healthz/readme'))
        self.assertFalse(dirscan.is_rewrite('/login.html', 200, ''))
        self.assertFalse(dirscan.is_rewrite('/admin', 301, '/admin/'))  # a directory's trailing slash
        self.assertFalse(dirscan.is_rewrite('/old.php', 301, '/new'))  # a real move

    def test_is_case_redirect(self):
        self.assertTrue(dirscan.is_case_redirect('/Backup', 301, '/backup'))
        self.assertTrue(dirscan.is_case_redirect('/CGI-BIN', 301, 'https://www.example.com/cgi-bin/'))
        self.assertFalse(dirscan.is_case_redirect('/backup', 301, '/backup/'))  # a directory's trailing slash
        self.assertFalse(dirscan.is_case_redirect('/Backup', 200, ''))
        self.assertFalse(dirscan.is_case_redirect('/Backup', 301, '/login'))  # a real move

    def test_a_server_that_lower_cases_urls_is_not_a_pool(self):
        scan = self._scan()
        self._host(scan, 'www.example.com')
        words = ['/Admin', '/IMG', '/Backup', '/Partners', '/Management']
        site = FakeSite({**{w: _fp(301, location=w.lower()) for w in words}, '/admin': _fp(200, 'Admin', 900)})
        with mock.patch.object(dirscan, 'words', lambda level=0: (['/admin', *words], []) if level == 0 else ([], [])):
            summary = dirscan.run_for_scan(scan.id, dispatch=site.dispatch)
        stored = set(DiscoveredPath.objects.filter(last_scan=scan).values_list('path', flat=True))
        self.assertEqual(stored, {'/admin'})
        self.assertEqual(summary['found'], 1)

    def test_names_of_one_site_are_asked_once(self):
        scan = self._scan()
        ip = IpAddress.objects.create(address='198.51.100.7')
        other_ip = IpAddress.objects.create(address='198.51.100.8')
        for name in ('example.com', 'mail.example.com', 'webmail.example.com', 'shop.example.com'):
            self._host(scan, name).ip_addresses.add(other_ip if name == 'shop.example.com' else ip)
        front = {'status': 200, 'title': 'Welcome', 'length': 5000, 'location': ''}
        with mock.patch.object(dirscan, '_root', lambda project_id, name: front):
            hosts, skipped = dirscan.scan_hosts(scan)
        self.assertEqual([h['name'] for h in hosts], ['example.com', 'shop.example.com'])
        self.assertEqual(skipped, {'mail.example.com': 'same site as example.com', 'webmail.example.com': 'same site as example.com'})
        with mock.patch.dict('os.environ', {'PENTY_DIRSCAN_SAME_SITE_ONCE': '0'}), \
                mock.patch.object(dirscan, '_root', lambda project_id, name: front):
            self.assertEqual(len(dirscan.scan_hosts(scan)[0]), 4)
        with mock.patch.object(dirscan, '_root', lambda project_id, name: None):  # front page unknown: never merged
            self.assertEqual(len(dirscan.scan_hosts(scan)[0]), 4)

    def test_clean_url_rewrites_and_health_answers_are_not_a_pool(self):
        scan = self._scan()
        self._host(scan, 'app.example.com')
        rewrites = {p: _fp(301, location=p.rsplit('.', 1)[0]) for p in ('/login.html', '/readme.html', '/swagger-ui.html', '/index.html')}
        site = FakeSite({'/healthz': _fp(200, length=2), '/admin.php': _fp(200, 'Admin', 900), **rewrites})
        with mock.patch.dict('os.environ', {'PENTY_DIRSCAN_DEPTH': '2'}):
            summary = dirscan.run_for_scan(scan.id, dispatch=site.dispatch)
        self.assertEqual(sorted(DiscoveredPath.objects.values_list('path', flat=True)), ['/admin.php', '/healthz'])
        self.assertEqual(summary['levels'], 1)  # /healthz is not asked into
        self.assertFalse([p for _, p in site.asked if p.startswith('/healthz/')])

    def test_a_directory_that_answers_every_path_alike_is_not_a_pool_of_paths(self):
        scan = self._scan()
        self._host(scan, 'api.example.com')
        site = FakeSite({'/api': _fp(301, location='/api/'), '/api/swagger.json': _fp(200, 'Swagger', 4000)}, under={'/api': _fp(401, length=36)})
        with mock.patch.dict('os.environ', {'PENTY_DIRSCAN_DEPTH': '2'}):
            summary = dirscan.run_for_scan(scan.id, dispatch=site.dispatch)
        self.assertEqual(sorted(DiscoveredPath.objects.values_list('path', flat=True)), ['/api', '/api/swagger.json'])
        self.assertGreater(summary['catch_all'], 100)
