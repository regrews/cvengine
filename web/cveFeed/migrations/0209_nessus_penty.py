import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('cveFeed', '0208_nessus_policy'),
        ('targetApp', '0009_domain_display_name_printer'),
    ]

    operations = [
        migrations.AddField(
            model_name='nessusrun',
            name='external_ref',
            field=models.CharField(blank=True, db_index=True, default='', max_length=120),
        ),
        migrations.AddField(
            model_name='nessusrun',
            name='target',
            field=models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to='targetApp.domain'),
        ),
        migrations.AddField(
            model_name='nessusrun',
            name='report_gz',
            field=models.BinaryField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='nessusrun',
            name='report_size',
            field=models.BigIntegerField(default=0),
        ),
        migrations.AddField(
            model_name='nessusrun',
            name='report_partial',
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name='nessusrun',
            name='unreachable_since',
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
