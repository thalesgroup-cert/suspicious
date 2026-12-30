from django.conf import settings
from django.db import models

from domain_process.models import Domain
from hash_process.models import Hash
from ip_process.models import IP


class EmailFeederState(models.Model):
    is_running = models.BooleanField(default=False)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"Email Feeder is {'ON' if self.is_running else 'OFF'}"


class AllowListDomain(models.Model):
    id = models.AutoField(primary_key=True)
    domain = models.ForeignKey(
        Domain,
        on_delete=models.CASCADE,
        related_name="allow_lists",
        null=True,
        blank=True,
    )
    # Off by default: allow-listing a shared host (github.io) must not clear every subdomain under it.
    include_subdomains = models.BooleanField(default=False)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    creation_date = models.DateTimeField(auto_now_add=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["domain"], name="uniq_allowlistdomain_domain")]

    def __str__(self):
        return self.domain.value if self.domain else f"AllowListDomain #{self.id}"


class AllowListIp(models.Model):
    id = models.AutoField(primary_key=True)
    ip = models.ForeignKey(
        IP,
        on_delete=models.CASCADE,
        related_name="allow_lists",
        null=True,
        blank=True,
    )
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    creation_date = models.DateTimeField(auto_now_add=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["ip"], name="uniq_allowlistip_ip")]

    def __str__(self):
        return self.ip.address if self.ip else f"AllowListIp #{self.id}"


class WatcherLegitDomain(models.Model):
    id = models.AutoField(primary_key=True)
    watcher_id = models.IntegerField(unique=True, null=True, blank=True)
    domain = models.ForeignKey(
        Domain,
        on_delete=models.CASCADE,
        related_name="legit_lists",
        null=True,
        blank=True,
    )
    status = models.CharField(max_length=100, blank=True, default="")
    remote_last_update = models.DateTimeField(null=True, blank=True)
    raw_payload = models.JSONField(default=dict, blank=True)
    creation_date = models.DateTimeField(auto_now_add=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["domain"], name="uniq_watcher_legit_domain"),
        ]

    def __str__(self):
        return self.domain.value if self.domain else f"WatcherLegitDomain #{self.id}"


class DenyListDomain(models.Model):
    id = models.AutoField(primary_key=True)
    domain = models.ForeignKey(
        Domain,
        on_delete=models.CASCADE,
        related_name="deny_lists",
        null=True,
        blank=True,
    )
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    creation_date = models.DateTimeField(auto_now_add=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["domain"], name="uniq_denylistdomain_domain")]

    def __str__(self):
        return self.domain.value if self.domain else f"DenyListDomain #{self.id}"


class WatcherMonitoredDomain(models.Model):
    id = models.AutoField(primary_key=True)
    watcher_id = models.IntegerField(unique=True, null=True, blank=True)
    domain = models.ForeignKey(
        Domain,
        on_delete=models.CASCADE,
        related_name="monitored_lists",
        null=True,
        blank=True,
    )
    status = models.CharField(max_length=100, blank=True, default="")
    remote_last_update = models.DateTimeField(null=True, blank=True)
    raw_payload = models.JSONField(default=dict, blank=True)
    creation_date = models.DateTimeField(auto_now_add=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["domain"], name="uniq_watcher_monitored_domain"),
        ]

    def __str__(self):
        return self.domain.value if self.domain else f"WatcherMonitoredDomain #{self.id}"


class CampaignDomainAllowList(models.Model):
    id = models.AutoField(primary_key=True)
    domain = models.ForeignKey(
        Domain,
        on_delete=models.CASCADE,
        related_name="campaign_allow_lists",
        null=True,
        blank=True,
    )
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    creation_date = models.DateTimeField(auto_now_add=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["domain"], name="uniq_campaigndomainallowlist_domain")]

    def __str__(self):
        return self.domain.value if self.domain else f"CampaignDomainAllowList #{self.id}"


class AllowListFile(models.Model):
    id = models.AutoField(primary_key=True)
    linked_file_hash = models.ForeignKey(
        Hash,
        on_delete=models.CASCADE,
        related_name="allow_lists",
        null=True,
        blank=True,
    )
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    creation_date = models.DateTimeField(auto_now_add=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["linked_file_hash"], name="uniq_allowlistfile_hash")]

    def __str__(self):
        return self.linked_file_hash.value if self.linked_file_hash else f"AllowListFile #{self.id}"


class AllowListFiletype(models.Model):
    id = models.AutoField(primary_key=True)
    filetype = models.CharField(max_length=200)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    creation_date = models.DateTimeField(auto_now_add=True)
    last_update = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.filetype


class RuntimeConfig(models.Model):
    """Non-secret runtime config seeded from settings.json, editable in admin.

    ``key`` is a dotted settings path (e.g. "integrations.cortex.url").
    ``value`` is JSON so str/int/bool/list/dict round-trip unchanged.
    """

    SCOPE_CHOICES = (("shared", "shared"), ("backend", "backend"), ("feeder", "feeder"))

    scope = models.CharField(max_length=20, choices=SCOPE_CHOICES, default="backend")
    key = models.CharField(max_length=200)
    value = models.JSONField()
    page_values = models.JSONField(
        # db_default: a process still running the previous release can insert a row during a deploy
        default=dict, db_default={}, blank=True,
        help_text="Fields changed on the connector page. seed_config keeps them over settings.json.",
    )
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = "Runtime config entry"
        verbose_name_plural = "Runtime config"
        constraints = [
            models.UniqueConstraint(fields=["scope", "key"], name="uniq_scope_key"),
        ]

    def __str__(self):
        return self.key

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        from settings.config import invalidate_cache
        invalidate_cache(self.key)

    def delete(self, *args, **kwargs):
        key = self.key
        super().delete(*args, **kwargs)
        from settings.config import invalidate_cache
        invalidate_cache(key)


class ListChangeLog(models.Model):
    """Append-only audit trail for the editable Settings allow/deny lists.

    Rows are written by ``SettingsListSectionService`` only (never edited), so
    "who removed X and when" survives the deletion of the list row itself.
    ``username`` is a snapshot kept when the user account is later deleted.
    History starts when this table is deployed; earlier changes are not known.
    """

    ACTION_CHOICES = (("added", "added"), ("removed", "removed"), ("changed", "changed"))

    section = models.CharField(max_length=40)
    value = models.CharField(max_length=512)
    action = models.CharField(max_length=10, choices=ACTION_CHOICES)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+"
    )
    username = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [models.Index(fields=["section", "-created_at"], name="listchangelog_sec_created")]

    def __str__(self):
        return f"{self.action} {self.section}:{self.value}"



WATCH_FIELDS = ("subject", "body", "sender", "url", "attachment")


class WatchRule(models.Model):
    """A pattern the SOC wants to hear about when a submission contains it (``pattern_watch`` connector)."""

    name = models.CharField(max_length=120, unique=True)
    pattern = models.CharField(max_length=500)
    is_regex = models.BooleanField(default=False)
    # Subset of WATCH_FIELDS; empty means all of them.
    fields = models.JSONField(default=list, blank=True)
    # more patterns for this rule: {"join": "all"|"any", "more": [...]}; {} = the pattern alone
    conditions = models.JSONField(default=dict, db_default={}, blank=True)
    enabled = models.BooleanField(default=True)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    creation_date = models.DateTimeField(auto_now_add=True)
    last_update = models.DateTimeField(auto_now=True)

    def __str__(self) -> str:
        return self.name


class CaseWatchHit(models.Model):
    """One rule matched in one case. Unique per case and rule name, so a redelivery never alerts twice."""

    case = models.ForeignKey("case_handler.Case", on_delete=models.CASCADE, related_name="watch_hits")
    rule = models.ForeignKey(WatchRule, null=True, on_delete=models.SET_NULL, related_name="hits")
    rule_name = models.CharField(max_length=120)
    field = models.CharField(max_length=20)
    excerpt = models.CharField(max_length=200, blank=True)
    # True once the SOC mail for this hit went out; a retry sends only the hits still False.
    alerted = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["case", "rule_name"], name="uniq_watchhit_case_rule")]


class StoredSecret(models.Model):
    """A secret kept in the database, encrypted with ``SECRETS_MASTER_KEY``.

    Used when no Vault is configured. The ciphertext also seals the secret's own name,
    so a row copied onto another key does not decrypt. Never shown in the admin or the API.
    """

    key = models.CharField(max_length=200, unique=True)
    ciphertext = models.TextField()
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.key


class SettingChange(models.Model):
    """One save or reset of an analysis option on the Settings page."""

    key = models.CharField(max_length=200, db_index=True)
    reset = models.BooleanField(default=False)
    old_value = models.JSONField(null=True)
    new_value = models.JSONField(null=True)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.key} at {self.created_at:%Y-%m-%d %H:%M}"


class Mailbox(models.Model):
    """One mailbox the email feeder reads. Its password and client key are in the secret store, never here."""

    ENCRYPTION = (("tls", "TLS"), ("none", "None"))

    name = models.CharField(max_length=100, unique=True)
    enabled = models.BooleanField(default=True)
    host = models.CharField(max_length=253)
    port = models.PositiveIntegerField()
    encryption = models.CharField(max_length=4, choices=ENCRYPTION, default="tls")
    login = models.CharField(max_length=320)
    folder = models.CharField(max_length=200, default="INBOX")
    ca_cert = models.TextField(blank=True, default="")
    client_cert = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.name
