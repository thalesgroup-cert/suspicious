from django.db import models


class Indicator(models.Model):
    """One value of one kind, whatever mail or group it was seen in."""
    kind = models.CharField(max_length=20)
    value = models.TextField()
    value_sha256 = models.CharField(max_length=64)
    first_seen = models.DateTimeField(auto_now_add=True)
    last_seen = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["kind", "value_sha256"], name="uniq_indicator_kind_value")]

    def __str__(self):
        return f"{self.kind}: {self.value[:80]}"


class Sighting(models.Model):
    """Where an indicator was seen, and what was decided about it there."""
    indicator = models.ForeignKey(Indicator, on_delete=models.CASCADE, related_name="sightings")
    mail = models.ForeignKey("mail_feeder.Mail", on_delete=models.CASCADE, null=True, blank=True,
                             related_name="ioc_sightings")
    observable_group = models.ForeignKey("case_handler.ObservableGroup", on_delete=models.CASCADE, null=True,
                                         blank=True, related_name="ioc_sightings")
    place = models.CharField(max_length=20)
    raw = models.TextField(blank=True)  # the matched text only, as written
    decision = models.CharField(max_length=10)
    reason = models.CharField(max_length=40, blank=True)
    extractor_version = models.PositiveSmallIntegerField()

    class Meta:
        constraints = [models.CheckConstraint(
            condition=(models.Q(mail__isnull=False, observable_group__isnull=True)
                       | models.Q(mail__isnull=True, observable_group__isnull=False)),
            name="sighting_one_owner_chk",
        )]
