from api.permissions.has_perm import HasPerm


class CanManageWorkflows(HasPerm):
    """The editor of analysis workflows: the Admin and CERT role groups."""

    message = "Admin/CERT only."
    perm = "manage_workflows"
