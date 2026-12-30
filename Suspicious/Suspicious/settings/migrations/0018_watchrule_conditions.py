from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [("settings", "0017_stored_secret")]

    operations = [
        migrations.AddField(
            model_name="watchrule",
            name="conditions",
            field=models.JSONField(blank=True, default=dict),
        ),
    ]
