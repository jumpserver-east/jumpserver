from django.db import migrations


class Migration(migrations.Migration):
    # Joins the luxshare 4.10 migration branch with the v4 one. The luxshare
    # migration keeps its original name so existing databases upgrade cleanly.

    dependencies = [
        ('audits', '0008_ftploghmac_operateloghmac_passwordchangeloghmac_and_more'),
        ('audits', '0009_alter_passwordchangelog_datetime'),
    ]

    operations = []
