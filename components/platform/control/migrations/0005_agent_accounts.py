from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('control', '0004_livefire_records')]
    operations = [migrations.AddField(model_name='profile', name='agent_module',
                                      field=models.CharField(blank=True, default='', max_length=64))]
