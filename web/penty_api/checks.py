"""The check families a scan profile chooses from, and the pipeline stages (``cveFeed.discovery._stage`` names) each one runs.

The bookkeeping stages in ``ALWAYS`` run in every profile: without correlation, triage and the change log a scan would store hosts and
findings that nothing reads."""

DISCOVERY_NONE = 'none'
DISCOVERY_MODES = (DISCOVERY_NONE, 'passive', 'standard', 'deep')

CHECKS = {
    'ports': {
        'label': 'Ports and services',
        'description': 'Port sweep and nmap service/version detection, network service templates, exposed databases, SSH and RDP checks.',
        'stages': ('nmap_scan', 'nuclei_netdetect_scan', 'db_exposure_scan', 'ssh_probe', 'rdp_screenshot'),
    },
    'web': {
        'label': 'Web fingerprint',
        'description': 'Technology pass, WAF fingerprint, web route checks, version and identity probes, Java runtime and node2shell checks.',
        'stages': ('nuclei_light_scan', 'wafw00f', 'route_auth_scan', 'version_probes', 'version_sources', 'java_runtime', 'node2shell'),
    },
    'nuclei': {
        'label': 'Vulnerability templates',
        'description': 'Nuclei vulnerability templates chosen for each host, and the checks of the CVEs matched to it.',
        'stages': ('nuclei_targeted_scan',),
    },
    'wordpress': {
        'label': 'WordPress',
        'description': 'WPScan on every host that looks like WordPress.',
        'stages': ('wpscan',),
    },
    'secrets': {
        'label': 'Exposed secrets',
        'description': 'Kingfisher over the pages and scripts the hosts serve; every key found is checked with its provider.',
        'stages': ('secrets_scan',),
    },
    'screenshots': {
        'label': 'Screenshots',
        'description': 'Browser screenshots of the web pages.',
        'stages': ('web_screenshot',),
    },
    'hygiene': {
        'label': 'TLS and email hygiene',
        'description': 'Certificates, TLS configuration, SPF, DKIM, DMARC and CAA of the scanned target.',
        'stages': ('host_hygiene', 'hygiene'),
    },
    'dirscan': {
        'label': 'Directory scan',
        'description': 'Wordlist content discovery on the web hosts (directories and files that answer), through the Sentinel\'s subdirectory '
                       'probe. Hosts behind a CDN are skipped. Slow: part of the Deep Scan.',
        'stages': ('dir_scan',),
    },
}

# The families the Full Scan leaves out (slow ones that belong to the Deep Scan).
DEEP_ONLY = ('dirscan',)

ALWAYS = frozenset({'cve_correlation', 'triage', 'asset_changes'})

# The system profiles Penty seeds (``ensure_system_profiles``); a system profile is matched by its key, never by name.
SYSTEM_PROFILES = {
    'recon': {'name': 'Recon Only', 'discovery': 'standard', 'checks': ['ports', 'web'],
              'description': 'Subdomain discovery, ports and services, technology fingerprint. No vulnerability templates.'},
    'port_scan': {'name': 'Port Scan', 'discovery': DISCOVERY_NONE, 'checks': ['ports'],
                  'description': 'Ports and services of the given hosts, without discovery.'},
    'nuclei': {'name': 'Nuclei Only', 'discovery': DISCOVERY_NONE, 'checks': ['web', 'nuclei'],
               'description': 'Technology fingerprint and vulnerability templates on the given hosts, without discovery.'},
    'full': {'name': 'Full Scan', 'discovery': 'standard', 'checks': [c for c in CHECKS if c not in DEEP_ONLY],
             'description': 'Discovery and every check.'},
    'deep': {'name': 'Deep Scan', 'discovery': 'deep', 'checks': list(CHECKS),
             'description': 'Deep discovery (more sources and brute force) and every check, directory scan included. Slow.'},
}


def clean_checks(values):
    """The known check keys of ``values`` in catalog order, or ValueError naming the unknown ones."""
    if not isinstance(values, (list, tuple)):
        raise ValueError('checks must be a list')
    wanted = {str(v).strip() for v in values if str(v).strip()}
    unknown = sorted(wanted - set(CHECKS))
    if unknown:
        raise ValueError(f'unknown check(s): {", ".join(unknown)}; known: {", ".join(CHECKS)}')
    return [key for key in CHECKS if key in wanted]


def stages_for(checks):
    """Every stage name the checks allow, plus the bookkeeping stages."""
    stages = set(ALWAYS)
    for key in checks:
        stages.update(CHECKS[key]['stages'])
    return sorted(stages)


def catalog():
    return [{'key': key, 'label': c['label'], 'description': c['description'], 'stages': list(c['stages'])} for key, c in CHECKS.items()]
