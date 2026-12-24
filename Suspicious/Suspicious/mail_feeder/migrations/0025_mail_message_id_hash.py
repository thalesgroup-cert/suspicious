from django.db import migrations, models


class Migration(migrations.Migration):
    """Expand step: an empty column on every row. Run `manage.py backfill_message_id_hash` after deploying."""

    dependencies = [
        ('mail_feeder', '0024_mail_content_flags'),
    ]

    operations = [
        migrations.AddField(
            model_name='mail',
            name='message_id_hash',
            field=models.CharField(blank=True, db_index=True, default='', max_length=64),
        ),
    ]
