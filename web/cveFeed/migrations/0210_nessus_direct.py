from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('cveFeed', '0209_nessus_penty'),
    ]

    operations = [
        migrations.AddField(
            model_name='nessusrun',
            name='direct',
            field=models.BooleanField(default=False),
        ),
    ]
