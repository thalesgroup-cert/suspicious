from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("settings", "0020_settingchange")]

    operations = [
        migrations.CreateModel(
            name="Mailbox",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("name", models.CharField(max_length=100, unique=True)),
                ("enabled", models.BooleanField(default=True)),
                ("host", models.CharField(max_length=253)),
                ("port", models.PositiveIntegerField()),
                ("encryption", models.CharField(choices=[("tls", "TLS"), ("none", "None")], default="tls",
                                                max_length=4)),
                ("login", models.CharField(max_length=320)),
                ("folder", models.CharField(default="INBOX", max_length=200)),
                ("ca_cert", models.TextField(blank=True, default="")),
                ("client_cert", models.TextField(blank=True, default="")),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
        ),
    ]
