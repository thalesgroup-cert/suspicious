from api.permissions.has_perm import HasPerm


class CanReadBlocklist(HasPerm):
    """The blocklist feed: Admin, CERT, or a service account in ``BlocklistReader`` that holds nothing else."""

    message = "Not authorized to read the blocklist."
    perm = "read_blocklist"
