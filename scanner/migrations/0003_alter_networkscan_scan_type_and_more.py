from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('scanner', '0002_alter_networkscan_scan_type'),
    ]

    operations = [
        migrations.AlterField(
            model_name='networkscan',
            name='scan_type',
            field=models.CharField(choices=[('ping', 'Ping Sweep'), ('ports', 'Port Scan'), ('web_audit', 'Auditoría Web'), ('local_ping', 'Local Ping Sweep'), ('local_full_scan', 'Local Full Scan')], max_length=50),
        ),
        migrations.AlterField(
            model_name='networkscan',
            name='vulnerabilities',
            field=models.JSONField(default=list),
        ),
    ]