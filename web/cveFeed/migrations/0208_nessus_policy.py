from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('cveFeed', '0207_nessus'),
    ]

    operations = [
        migrations.AddField(
            model_name='nessussettings',
            name='policy_id',
            field=models.IntegerField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name='nessussettings',
            name='policy_name',
            field=models.CharField(blank=True, default='', max_length=200),
        ),
    ]
