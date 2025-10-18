from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('scanner', '0001_initial'),
    ]

    operations = [
        migrations.AlterField(
            model_name='networkscan',
            name='scan_type',
            field=models.CharField(choices=[('ping', 'Ping Sweep'), ('ports', 'Port Scan'), ('local_ping', 'Local Ping Sweep'), ('local_full_scan', 'Local Full Scan')], max_length=50),
        ),
    ]