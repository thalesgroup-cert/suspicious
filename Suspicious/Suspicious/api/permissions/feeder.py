from api.permissions.has_perm import HasPerm


class CanManageFeeder(HasPerm):
    """The Admin role, and superusers: the one configuration a superuser gets without the group."""

    message = "Admin only."
    perm = "manage_feeder"

    def has_permission(self, request, view) -> bool:
        user = request.user
        if user and user.is_authenticated and user.is_active and user.is_superuser:
            return True
        return super().has_permission(request, view)
