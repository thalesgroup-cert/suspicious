from django.db import migrations, models


class Migration(migrations.Migration):
    """Code of the previous release, after a rollback or during a deploy, inserts rules without this column."""

    dependencies = [("settings", "0021_mailbox")]

    operations = [
        migrations.AlterField(
            model_name="watchrule",
            name="conditions",
            field=models.JSONField(blank=True, db_default={}, default=dict),
        ),
    ]
