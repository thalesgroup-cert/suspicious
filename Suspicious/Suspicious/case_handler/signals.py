from django.db import transaction
from django.db.models.signals import post_delete
from django.dispatch import receiver

from case_handler.models import Case


@receiver(post_delete, sender=Case, dispatch_uid="case_forget_mail")
def forget_mail(sender, instance, **kwargs):
    from connectors.tasks import forget_case_mail

    case_id = instance.pk  # cleared on the instance after the delete
    # robust: the case is gone either way, a broker outage must not turn the delete into an error
    transaction.on_commit(lambda: forget_case_mail.delay(case_id), robust=True)
