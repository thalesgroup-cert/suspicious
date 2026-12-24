from django.db import migrations, models


class Migration(migrations.Migration):
    """The 30-day review queue (ai_model.queue.disagreements) filters finalised cases by this column."""

    dependencies = [
        ('case_handler', '0040_case_narration'),
    ]

    operations = [
        migrations.AlterField(
            model_name='case',
            name='finalized_at',
            field=models.DateTimeField(blank=True, db_index=True, null=True, verbose_name='Finalized At'),
        ),
    ]
