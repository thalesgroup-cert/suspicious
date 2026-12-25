import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True

    dependencies = [("case_handler", "0041_case_finalized_at_index"), ("mail_feeder", "0025_mail_message_id_hash")]

    operations = [
        migrations.CreateModel(
            name="Indicator",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("kind", models.CharField(max_length=20)),
                ("value", models.TextField()),
                ("value_sha256", models.CharField(max_length=64)),
                ("first_seen", models.DateTimeField(auto_now_add=True)),
                ("last_seen", models.DateTimeField(auto_now=True)),
            ],
            options={"constraints": [models.UniqueConstraint(fields=("kind", "value_sha256"),
                                                             name="uniq_indicator_kind_value")]},
        ),
        migrations.CreateModel(
            name="Sighting",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("place", models.CharField(max_length=20)),
                ("raw", models.TextField(blank=True)),
                ("decision", models.CharField(max_length=10)),
                ("reason", models.CharField(blank=True, max_length=40)),
                ("extractor_version", models.PositiveSmallIntegerField()),
                ("indicator", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="sightings",
                                                to="ioc_extract.indicator")),
                ("mail", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.CASCADE,
                                           related_name="ioc_sightings", to="mail_feeder.mail")),
                ("observable_group", models.ForeignKey(
                    blank=True, null=True, on_delete=django.db.models.deletion.CASCADE, related_name="ioc_sightings",
                    to="case_handler.observablegroup")),
            ],
            options={"constraints": [models.CheckConstraint(
                condition=models.Q(
                    models.Q(("mail__isnull", False), ("observable_group__isnull", True)),
                    models.Q(("mail__isnull", True), ("observable_group__isnull", False)),
                    _connector="OR",
                ),
                name="sighting_one_owner_chk",
            )]},
        ),
    ]
