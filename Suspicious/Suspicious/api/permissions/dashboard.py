from api.permissions.has_perm import HasPerm


class StatsReadPermission(HasPerm):
    """
    Restrict stats/dashboard endpoints to elevated operational roles.

    Current policy:
    - allow staff/superusers
    - allow users in CISO, CERT, or Admin groups (they hold ``view_stats``)
    - deny everyone else
    """

    perm = "view_stats"
    allow_staff = True
