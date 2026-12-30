from django.db import migrations, models


class Migration(migrations.Migration):
    """Expand step: one online index on the job ledger, for the operator analyzer-health page."""

    dependencies = [
        ("cortex_job", "0018_living_verdict_recheck"),
    ]

    operations = [
        migrations.AddIndex(
            model_name="caseanalyzerjob",
            index=models.Index(fields=["analyzer", "status", "created_at"], name="caj_analyzer_status_created"),
        ),
    ]
