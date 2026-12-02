import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):

    initial = True

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
        ('startScan', '0038_vulnerability_nuclei_fields'),
    ]

    operations = [
        migrations.CreateModel(
            name='ScanProfile',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('name', models.CharField(max_length=120, unique=True)),
                ('description', models.TextField(blank=True, default='')),
                ('system_key', models.CharField(blank=True, max_length=40, null=True, unique=True)),
                ('discovery', models.CharField(choices=[('none', 'none'), ('passive', 'passive'), ('standard', 'standard'), ('deep', 'deep')],
                                               default='standard', max_length=8)),
                ('checks', models.JSONField(blank=True, default=list)),
                ('force', models.BooleanField(default=True)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('updated_at', models.DateTimeField(auto_now=True)),
            ],
            options={'ordering': ['name']},
        ),
        migrations.CreateModel(
            name='PentyScan',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('profile_name', models.CharField(blank=True, default='', max_length=120)),
                ('discovery', models.CharField(default='standard', max_length=8)),
                ('checks', models.JSONField(blank=True, default=list)),
                ('stages', models.JSONField(blank=True, default=list)),
                ('hosts', models.JSONField(blank=True, default=list)),
                ('force', models.BooleanField(default=True)),
                ('external_ref', models.CharField(blank=True, db_index=True, default='', max_length=120)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('created_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+',
                                                 to=settings.AUTH_USER_MODEL)),
                ('profile', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='scans',
                                              to='penty_api.scanprofile')),
                ('scan', models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, related_name='penty', to='startScan.scanhistory')),
            ],
        ),
    ]
