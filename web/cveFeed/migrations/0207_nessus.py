import cvengine.crypto_fields
import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


def schedule(apps, schema_editor):
    Interval = apps.get_model('django_celery_beat', 'IntervalSchedule')
    PeriodicTask = apps.get_model('django_celery_beat', 'PeriodicTask')
    interval, _ = Interval.objects.get_or_create(every=1, period='minutes')
    PeriodicTask.objects.get_or_create(
        name='cvengine-nessus-poll',
        defaults={'task': 'nessus_tick', 'interval': interval, 'enabled': True, 'queue': 'nessus_queue'})


def unschedule(apps, schema_editor):
    apps.get_model('django_celery_beat', 'PeriodicTask').objects.filter(name='cvengine-nessus-poll').delete()


class Migration(migrations.Migration):

    dependencies = [
        ('cveFeed', '0206_connected_sources'),
        ('dashboard', '0042_credential_checks_on'),
        ('django_celery_beat', '0001_initial'),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name='NessusSettings',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('enabled', models.BooleanField(default=False)),
                ('base_url', models.CharField(blank=True, default='', max_length=300)),
                ('username', models.CharField(blank=True, default='', max_length=128)),
                ('password', cvengine.crypto_fields.EncryptedCharField(blank=True, default='', max_length=cvengine.crypto_fields.ENCRYPTED_COLUMN_LENGTH)),
                ('verify_tls', models.BooleanField(default=True)),
                ('ui_api_token', models.CharField(blank=True, default='22a45aba-b71e-45d9-a7e2-147cb7036dc9', max_length=128)),
                ('template_uuid', models.CharField(blank=True, default='731a8e52-3ea6-a291-ec0a-d2ff0619c19d7bd788d6be818b65', max_length=100)),
                ('folder_id', models.IntegerField(default=3)),
                ('scan_name_template', models.CharField(blank=True, default='cvENGINE - {project}', max_length=120)),
                ('max_hours', models.PositiveSmallIntegerField(default=4)),
                ('state', models.JSONField(blank=True, default=dict)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('updated_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to=settings.AUTH_USER_MODEL)),
            ],
        ),
        migrations.CreateModel(
            name='NessusRun',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('status', models.CharField(default='queued', max_length=10)),
                ('hosts', models.JSONField(blank=True, default=dict)),
                ('scan_name', models.CharField(blank=True, default='', max_length=200)),
                ('nessus_scan_id', models.IntegerField(blank=True, null=True)),
                ('nessus_scan_uuid', models.CharField(blank=True, default='', max_length=100)),
                ('nessus_status', models.CharField(blank=True, default='', max_length=30)),
                ('progress', models.IntegerField(default=0)),
                ('summary', models.JSONField(blank=True, default=dict)),
                ('error', models.CharField(blank=True, default='', max_length=300)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('started_at', models.DateTimeField(blank=True, null=True)),
                ('finished_at', models.DateTimeField(blank=True, null=True)),
                ('project', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='nessus_runs', to='dashboard.project')),
                ('requested_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to=settings.AUTH_USER_MODEL)),
            ],
            options={
                'ordering': ['-id'],
                'indexes': [models.Index(fields=['project', '-id'], name='nessusrun_proj_id_idx'), models.Index(fields=['status', 'id'], name='nessusrun_status_idx')],
                'constraints': [models.UniqueConstraint(condition=models.Q(('status', 'running')), fields=('status',), name='uniq_nessusrun_one_running')],
            },
        ),
        migrations.RunPython(schedule, unschedule),
    ]
