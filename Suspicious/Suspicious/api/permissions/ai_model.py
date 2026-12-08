from api.permissions.has_perm import HasPerm


# A superuser without the Admin group is refused on purpose: Ruling F14 follows IsAdminOrCERT, group only.
class IsAdmin(HasPerm):
    """Writes of the AI model card (Ruling F14)."""

    message = "Admin only."
    perm = "manage_ai_model"


class IsAdminOrCISO(HasPerm):
    """Reads of the AI model card (Ruling F14)."""

    message = "Admin/CISO only."
    perm = "view_ai_model"
