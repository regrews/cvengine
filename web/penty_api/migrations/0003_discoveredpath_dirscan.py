import django.db.models.deletion
from django.db import migrations, models

ALL = ['ports', 'web', 'nuclei', 'wordpress', 'secrets', 'screenshots', 'hygiene']


def deep_gets_dirscan(apps, schema_editor):
    """The Deep Scan system profile runs the new directory scan; the Full Scan does not (penty_api.checks.DEEP_ONLY)."""
    ScanProfile = apps.get_model('penty_api', 'ScanProfile')
    for profile in ScanProfile.objects.filter(system_key='deep'):
        if 'dirscan' not in (profile.checks or []):
            profile.checks = list(profile.checks or []) + ['dirscan']
            profile.description = 'Deep discovery (more sources and brute force) and every check, directory scan included. Slow.'
            profile.save(update_fields=['checks', 'description'])


class Migration(migrations.Migration):
    dependencies = [
        ('penty_api', '0002_system_profiles'),
        ('startScan', '0038_vulnerability_nuclei_fields'),
        ('targetApp', '0009_domain_display_name_printer'),
    ]
    operations = [
        migrations.CreateModel(
            name='DiscoveredPath',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('project_id', models.IntegerField(blank=True, db_index=True, null=True)),
                ('host', models.CharField(max_length=253)),
                ('scheme', models.CharField(max_length=5)),
                ('port', models.IntegerField()),
                ('path', models.CharField(max_length=500)),
                ('status', models.IntegerField()),
                ('title', models.CharField(blank=True, default='', max_length=200)),
                ('length', models.BigIntegerField(default=0)),
                ('location', models.CharField(blank=True, default='', max_length=500)),
                ('server', models.CharField(blank=True, default='', max_length=60)),
                ('source', models.CharField(blank=True, default='', max_length=20)),
                ('first_seen', models.DateTimeField()),
                ('last_seen', models.DateTimeField()),
                ('domain', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='penty_paths', to='targetApp.domain')),
                ('last_scan', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='penty_paths',
                                                to='startScan.scanhistory')),
            ],
            options={
                'indexes': [models.Index(fields=['last_scan', 'host'], name='penty_path_scan_host')],
                'constraints': [models.UniqueConstraint(fields=('domain', 'host', 'scheme', 'port', 'path'), name='penty_path_unique')],
            },
        ),
        migrations.RunPython(deep_gets_dirscan, migrations.RunPython.noop),
    ]
