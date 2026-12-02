from django.db import migrations

# The system profiles Penty starts with (penty_api.checks.SYSTEM_PROFILES, copied: a migration never imports code that may change later).
PROFILES = {
    'recon': ('Recon Only', 'standard', ['ports', 'web'], 'Subdomain discovery, ports and services, technology fingerprint. No vulnerability templates.'),
    'port_scan': ('Port Scan', 'none', ['ports'], 'Ports and services of the given hosts, without discovery.'),
    'nuclei': ('Nuclei Only', 'none', ['web', 'nuclei'], 'Technology fingerprint and vulnerability templates on the given hosts, without discovery.'),
    'full': ('Full Scan', 'standard', ['ports', 'web', 'nuclei', 'wordpress', 'secrets', 'screenshots', 'hygiene'], 'Discovery and every check.'),
    'deep': ('Deep Scan', 'deep', ['ports', 'web', 'nuclei', 'wordpress', 'secrets', 'screenshots', 'hygiene'],
             'Deep discovery (more sources and brute force) and every check. Slow.'),
}


def seed(apps, schema_editor):
    ScanProfile = apps.get_model('penty_api', 'ScanProfile')
    for key, (name, discovery, checks, description) in PROFILES.items():
        if not ScanProfile.objects.filter(system_key=key).exists():
            ScanProfile.objects.create(system_key=key, name=name, discovery=discovery, checks=checks, description=description)


class Migration(migrations.Migration):
    dependencies = [('penty_api', '0001_initial')]
    operations = [migrations.RunPython(seed, migrations.RunPython.noop)]
