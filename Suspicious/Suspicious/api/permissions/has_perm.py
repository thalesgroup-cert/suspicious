"""One DRF permission for every role check: the user's role groups must hold ``profiles.<perm>`` (see profiles/roles.py)."""
from django.core.exceptions import ImproperlyConfigured
from rest_framework.permissions import BasePermission

from profiles.roles import has_role_permission


class HasPerm(BasePermission):
    """Subclass and set ``perm`` (a code from ``profiles.roles.PERMISSIONS``).

    A superuser who is not in the role group is refused, as the group-name checks always did. ``allow_staff`` lets
    staff and superusers through without the group, which only the dashboard does.
    """

    perm = ""
    allow_staff = False
    message = "Not authorized."

    def has_permission(self, request, view) -> bool:
        if not self.perm:
            raise ImproperlyConfigured(f"{type(self).__name__}.perm must be set")
        user = request.user
        if self.allow_staff and user and user.is_authenticated and (user.is_staff or user.is_superuser):
            return True
        return has_role_permission(user, self.perm)
