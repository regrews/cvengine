"""Joins the fork's Nessus/Penty migrations (0208_nessus_policy..0210_nessus_direct) with upstream's 0208..0216 after merging upstream 1.5.5.

Both lines start at 0207_nessus and reused the numbers 0208-0210; the fork's are already applied on its servers under their own names, so they
keep them and this empty migration makes the graph one line again."""
from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [('cveFeed', '0216_weekly_nvd_crosscheck'), ('cveFeed', '0210_nessus_direct')]
    operations = []
