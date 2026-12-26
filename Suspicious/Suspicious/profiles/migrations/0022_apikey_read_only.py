from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("profiles", "0021_manage_feeder_permission")]

    operations = [
        migrations.AddField(
            model_name="apikey",
            name="read_only",
            field=models.BooleanField(db_default=False, default=False, help_text="The key reads and changes nothing.",
                                      verbose_name="Read only"),
        ),
    ]
