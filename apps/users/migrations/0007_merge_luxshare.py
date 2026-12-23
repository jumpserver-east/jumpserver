from django.db import migrations


class Migration(migrations.Migration):
    # Joins the luxshare 4.10 migration branch with the v4 one. The luxshare
    # migration keeps its original name so existing databases upgrade cleanly.

    dependencies = [
        ('users', '0005_ukey'),
        ('users', '0006_user_ukey_sn'),
    ]

    operations = []
