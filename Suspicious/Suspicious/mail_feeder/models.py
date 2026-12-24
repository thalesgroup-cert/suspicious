from django.conf import settings
from django.db import models
from hash_process.models import Hash
from url_process.models import URL
from ip_process.models import IP
from domain_process.models import Domain
from email_process.models import MailAddress
from file_process.models import File

class Mail(models.Model):
    subject = models.CharField(max_length=255, db_index=True)
    reportedBy = models.CharField(max_length=255, db_index=True)
    preview_bucket = models.CharField(max_length=255, blank=True)
    preview_object_key = models.CharField(max_length=512, blank=True, db_index=True)
    mail_header = models.ForeignKey(
        'MailHeader', on_delete=models.CASCADE, related_name='mails',
        null=True, blank=True,
    )
    mail_body = models.ForeignKey(
        'MailBody', on_delete=models.CASCADE, related_name='mails',
        null=True, blank=True,
    )
    date = models.DateTimeField(db_index=True)
    mail_from = models.CharField(max_length=255, db_index=True, blank=True)
    to = models.CharField(max_length=255, db_index=True)
    cc = models.CharField(max_length=255, blank=True)
    bcc = models.CharField(max_length=255, blank=True)
    mail_id = models.CharField(max_length=255, db_index=True)
    times_sent = models.PositiveIntegerField(default=0)
    reporterNote = models.TextField(blank=True, default="")
    # [{"shown": text, "target": address}]: links whose visible address differs from where they go.
    link_mismatches = models.JSONField(default=list, blank=True)
    # [{"flag": name, "detail": text}]: hidden or split content (common.visible_text.content_flags). Advice only.
    content_flags = models.JSONField(default=list, blank=True)
    # sha256 of the normalised Message-ID, Mail.NO_MESSAGE_ID when the mail has none, "" until its header is
    # attached (or, for old rows, until backfill_message_id_hash runs). ai_model.messageid.match_case reads it.
    message_id_hash = models.CharField(max_length=64, blank=True, default="", db_default="", db_index=True)
    creation_date = models.DateTimeField(auto_now_add=True, db_index=True)
    last_update = models.DateTimeField(auto_now=True)

    NO_MESSAGE_ID = "none"

    class Meta:
        ordering = ['-date']

    def fill_message_id_hash(self) -> bool:
        """Set message_id_hash from the attached header; False while there is no header or it is already set."""
        if self.message_id_hash or not self.mail_header_id:
            return False
        from ai_model.messageid import message_id_hash, stored_message_id

        found = stored_message_id(self)
        self.message_id_hash = message_id_hash(found) if found else self.NO_MESSAGE_ID
        return True

    def save(self, *args, **kwargs):
        if self.fill_message_id_hash() and kwargs.get("update_fields") is not None:
            kwargs["update_fields"] = {*kwargs["update_fields"], "message_id_hash"}
        super().save(*args, **kwargs)

    def __str__(self):
        return f"Mail ID: {self.pk} - Subject: {self.subject[:50]}"


class MailHeader(models.Model):
    header_score = models.FloatField(default=5)
    header_confidence = models.FloatField(default=0)
    header_level = models.CharField(max_length=20, default='info')
    header_value = models.TextField()
    fuzzy_hash = models.CharField(max_length=64, db_index=True)
    times_sent = models.PositiveIntegerField(default=0)
    creation_date = models.DateTimeField(auto_now_add=True, db_index=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-creation_date']

    def __str__(self):
        return f"Header ID: {self.pk} - Hash: {self.fuzzy_hash[:20]}"


class MailBody(models.Model):
    body_score = models.FloatField(default=5)
    body_confidence = models.FloatField(default=0)
    body_level = models.CharField(max_length=20, default='info')
    body_value = models.TextField()
    fuzzy_hash = models.CharField(max_length=64, db_index=True)
    times_sent = models.PositiveIntegerField(default=0)
    creation_date = models.DateTimeField(auto_now_add=True, db_index=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-creation_date']

    def __str__(self):
        return f"Body ID: {self.pk} - Hash: {self.fuzzy_hash[:20]}"


class MailArtifact(models.Model):
    TYPE_CHOICES = [
        ('URL', 'URL'),
        ('IP', 'IP'),
        ('Hash', 'Hash'),
        ('Domain', 'Domain'),
        ('MailAddress', 'MailAddress'),
    ]
    mail = models.ForeignKey(
        Mail, on_delete=models.CASCADE, related_name='mail_artifacts', null=True, blank=True
    )
    artifact_score = models.FloatField(default=5)
    artifact_confidence = models.FloatField(default=0)
    artifact_level = models.CharField(max_length=20, default='info')
    artifact_type = models.CharField(max_length=20, choices=TYPE_CHOICES, db_index=True)
    artifactIsIp = models.ForeignKey(
        'ArtifactIsIp', on_delete=models.CASCADE,
        related_name='mail_artifacts', null=True, blank=True
    )
    artifactIsUrl = models.ForeignKey(
        'ArtifactIsUrl', on_delete=models.CASCADE,
        related_name='mail_artifacts', null=True, blank=True
    )
    artifactIsHash = models.ForeignKey(
        'ArtifactIsHash', on_delete=models.CASCADE,
        related_name='mail_artifacts', null=True, blank=True
    )
    artifactIsDomain = models.ForeignKey(
        'ArtifactIsDomain', on_delete=models.CASCADE,
        related_name='mail_artifacts', null=True, blank=True
    )
    artifactIsMailAddress = models.ForeignKey(
        'ArtifactIsMailAddress', on_delete=models.CASCADE,
        related_name='mail_artifacts', null=True, blank=True
    )
    creation_date = models.DateTimeField(auto_now_add=True, db_index=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-creation_date']

    def __str__(self):
        return f"{self.artifact_type} - Artifact ID: {self.pk}"


class ArtifactIsIp(models.Model):
    ip = models.ForeignKey(IP, on_delete=models.CASCADE, related_name='ip_artifacts')
    artifact = models.ForeignKey(
        'MailArtifact', on_delete=models.CASCADE, related_name='ip_artifacts',
    )
    times_sent = models.IntegerField(default=0)
    creation_date = models.DateTimeField(auto_now_add=True, db_index=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-creation_date']
        indexes = [
            models.Index(fields=['times_sent']),
        ]

    def __str__(self):
        return f"ArtifactIsIp ID: {self.pk} - IP ID: {self.ip_id} - Artifact ID: {self.artifact_id}"

class ArtifactIsUrl(models.Model):
    url = models.ForeignKey(URL, on_delete=models.CASCADE, related_name='url_artifacts')
    artifact = models.ForeignKey(
        'MailArtifact', on_delete=models.CASCADE, related_name='url_artifacts',
    )
    times_sent = models.IntegerField(default=0)
    creation_date = models.DateTimeField(auto_now_add=True, db_index=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-creation_date']
        indexes = [
            models.Index(fields=['times_sent']),
        ]

    def __str__(self):
        return f"ArtifactIsUrl ID: {self.pk} - URL ID: {self.url_id} - Artifact ID: {self.artifact_id}"



class ArtifactIsHash(models.Model):
    hash = models.ForeignKey(Hash, on_delete=models.CASCADE, related_name='hash_artifacts')
    artifact = models.ForeignKey(
        'MailArtifact', on_delete=models.CASCADE, related_name='hash_artifacts',
    )
    times_sent = models.IntegerField(default=0)
    creation_date = models.DateTimeField(auto_now_add=True, db_index=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-creation_date']
        indexes = [
            models.Index(fields=['times_sent']),
        ]

    def __str__(self):
        return f"ArtifactIsHash ID: {self.pk} - Hash ID: {self.hash_id} - Artifact ID: {self.artifact_id}"



class ArtifactIsDomain(models.Model):
    domain = models.ForeignKey(Domain, on_delete=models.CASCADE, related_name='domain_artifacts')
    artifact = models.ForeignKey(
        'MailArtifact', on_delete=models.CASCADE, related_name='domain_artifacts',
    )
    times_sent = models.IntegerField(default=0)
    creation_date = models.DateTimeField(auto_now_add=True, db_index=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-creation_date']
        indexes = [
            models.Index(fields=['times_sent']),
        ]

    def __str__(self):
        return f"ArtifactIsDomain ID: {self.pk} - Domain ID: {self.domain_id} - Artifact ID: {self.artifact_id}"



class ArtifactIsMailAddress(models.Model):
    mail_address = models.ForeignKey(
        MailAddress, on_delete=models.CASCADE, related_name='mail_address_artifacts',
    )
    artifact = models.ForeignKey(
        'MailArtifact', on_delete=models.CASCADE, related_name='mail_address_artifacts',
    )
    times_sent = models.IntegerField(default=0)
    creation_date = models.DateTimeField(auto_now_add=True, db_index=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-creation_date']
        indexes = [
            models.Index(fields=['times_sent']),
        ]

    def __str__(self):
        return f"ArtifactIsMailAddress ID: {self.pk} - MailAddress ID: {self.mail_address_id} - Artifact ID: {self.artifact_id}"


class MailArchive(models.Model):
    mail = models.ForeignKey(
        Mail, on_delete=models.CASCADE, related_name='mail_archive',
    )
    archive = models.ForeignKey(
        File, on_delete=models.CASCADE, related_name='mail_archive',
        null=True, blank=True,
    )
    bucket_name = models.CharField(max_length=255, db_index=True, blank=True)
    def __str__(self):
        return f"Mail ID: {self.mail_id} - Archive ID: {self.archive_id or 'None'}"



class MailAttachment(models.Model):
    mail = models.ForeignKey(
        Mail, on_delete=models.CASCADE, related_name='mail_attachments', null=True, blank=True
    )
    attachment_score = models.FloatField(default=5)
    attachment_confidence = models.FloatField(default=0)
    attachment_level = models.CharField(max_length=20, default='info')
    att_hash_score = models.FloatField(default=5)
    att_hash_confidence = models.FloatField(default=0)
    att_hash_level = models.CharField(max_length=20, default='info')
    file = models.ForeignKey(
        File, on_delete=models.CASCADE, related_name='mail_attachments',
        null=True, blank=True,
    )
    creation_date = models.DateTimeField(auto_now_add=True, db_index=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-creation_date']

    def __str__(self):
        return f"Attachment ID: {self.pk} - File ID: {self.file_id or 'None'}"



class MailInfo(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='mail_info',
    )
    mail = models.ForeignKey(
        Mail, on_delete=models.CASCADE, related_name='mail_info',
    )
    is_received = models.BooleanField(default=False)
    user_reception_informed = models.BooleanField(default=False)
    is_analyzed = models.BooleanField(default=False)
    user_analysis_informed = models.BooleanField(default=False)
    is_phishing = models.BooleanField(default=False)
    user_phishing_informed = models.BooleanField(default=False)
    is_dangerous = models.BooleanField(default=False)
    user_dangerous_informed = models.BooleanField(default=False)
    creation_date = models.DateTimeField(auto_now_add=True, db_index=True)
    last_update = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-creation_date']

    def __str__(self):
        return f"MailInfo ID: {self.pk} - Mail ID: {self.mail_id} - User ID: {self.user_id}"
