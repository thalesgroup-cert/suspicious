from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('case_handler', '0039_case_verdict_recovery'),
    ]

    operations = [
        migrations.AddField(
            model_name='case',
            name='narration',
            field=models.JSONField(blank=True, default=None, null=True),
        ),
    ]
