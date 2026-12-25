"""createsuperuser, plus the Admin role: a superuser alone is refused on the Settings page (profiles/roles.py)."""
from django.contrib.auth.management.commands import createsuperuser
from django.contrib.auth.models import Group, User

from profiles.roles import sync_role_permissions


class Command(createsuperuser.Command):
    help = "Create the administrator account: a superuser in the Admin role."

    def handle(self, *args, **options):
        earlier = list(User.objects.filter(is_superuser=True).values_list("pk", flat=True))
        super().handle(*args, **options)
        sync_role_permissions()
        for user in User.objects.filter(is_superuser=True).exclude(pk__in=earlier):
            user.groups.add(Group.objects.get(name="Admin"))
