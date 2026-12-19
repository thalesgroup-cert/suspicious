from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [("workflows", "0002_workflow_draft_and_choice")]

    operations = [
        migrations.AddField(
            model_name="workflow",
            name="description",
            field=models.CharField(blank=True, db_default="", default="", max_length=500),
        ),
        migrations.AddField(
            model_name="workflow",
            name="archived",
            field=models.BooleanField(db_default=False, default=False),
        ),
    ]
