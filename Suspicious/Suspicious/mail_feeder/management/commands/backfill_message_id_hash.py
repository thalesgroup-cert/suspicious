from django.core.management.base import BaseCommand

from mail_feeder.models import Mail

BATCH = 500


class Command(BaseCommand):
    help = (
        "Fill Mail.message_id_hash on mails stored before the column existed. Safe to run again and to stop: "
        "it only touches rows that are still empty and have a header. Until it has run, ai_model Message-ID "
        "matching falls back to the slow header scan."
    )

    def handle(self, *args, **options):
        done = 0
        while True:
            batch = list(Mail.objects.filter(message_id_hash="", mail_header__isnull=False)
                         .select_related("mail_header").order_by("pk")[:BATCH])
            if not batch:
                break
            for mail in batch:
                mail.fill_message_id_hash()
            Mail.objects.bulk_update(batch, ["message_id_hash"])
            done += len(batch)
        self.stdout.write(f"{done} mails filled")
