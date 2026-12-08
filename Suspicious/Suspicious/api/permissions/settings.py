from api.permissions.has_perm import HasPerm


class IsAdminOrCERT(HasPerm):
    message = "Admin/CERT only."
    perm = "manage_settings"
