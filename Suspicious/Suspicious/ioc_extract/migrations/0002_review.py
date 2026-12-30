import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("ioc_extract", "0001_initial"),
        ("mail_feeder", "0001_initial"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="Review",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("real", models.BooleanField()),
                ("updated_at", models.DateTimeField(auto_now=True)),
                ("indicator", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="reviews", to="ioc_extract.indicator")),
                ("mail", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="ioc_reviews", to="mail_feeder.mail")),
                ("reviewer", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="+", to=settings.AUTH_USER_MODEL)),
            ],
        ),
        migrations.AddConstraint(
            model_name="review",
            constraint=models.UniqueConstraint(fields=("indicator", "mail"), name="uniq_review_indicator_mail"),
        ),
    ]
