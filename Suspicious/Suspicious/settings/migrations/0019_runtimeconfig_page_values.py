from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("settings", "0018_watchrule_conditions")]

    operations = [
        migrations.AddField(
            model_name="runtimeconfig",
            name="page_values",
            field=models.JSONField(
                blank=True, default=dict, db_default={},
                help_text="Fields changed on the connector page. seed_config keeps them over settings.json.",
            ),
        ),
    ]
