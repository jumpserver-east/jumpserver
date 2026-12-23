from django.db import migrations


class Migration(migrations.Migration):
    # Joins the luxshare 4.10 migration branch with the v4 one. The luxshare
    # migration keeps its original name so existing databases upgrade cleanly.

    dependencies = [
        ('terminal', '0011_commandhmac_sessionhmac'),
        ('terminal', '0011_endpoint_magnus_port'),
    ]

    operations = []
