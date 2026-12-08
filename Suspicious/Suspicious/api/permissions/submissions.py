from django.db.models import Q
from rest_framework.permissions import BasePermission

from profiles.profiles_utils.scope import scoped_case_queryset
from profiles.roles import role_permission_codes

# ``view_all_submissions`` (CERT, Admin) sees every submission. ``view_scoped_submissions`` (CISO) is elevated too,
# but only inside its own scope (see submission_queryset).
_ELEVATED = frozenset({"view_all_submissions", "view_scoped_submissions"})


def user_has_submission_elevated_access(user) -> bool:
    return bool(role_permission_codes(user) & _ELEVATED)


def has_elevated_view(user, case) -> bool:
    """Analyst extras (raw data, internal comments) on ``case``: CERT/Admin always;
    a CISO only when acting in their scope role, not on their own submission."""
    codes = role_permission_codes(user)
    if not codes & _ELEVATED:
        return False
    if case.reporter_id != user.id:
        return True
    return "view_all_submissions" in codes


def submission_queryset(queryset, user):
    """Restrict a Case queryset to the submissions ``user`` may open.

    - CERT/Admin (any elevated group except CISO): every submission.
    - CISO: their own submissions plus those in their scope, resolved by
      ``scoped_case_queryset`` (scope "ALL" = everything, unset scope or
      missing CISOProfile = nothing beyond their own).
    - everyone else: their own submissions only.
    """
    if not user or not user.is_authenticated:
        return queryset.none()
    codes = role_permission_codes(user)
    if "view_all_submissions" in codes:
        return queryset
    own = Q(reporter=user)
    if "view_scoped_submissions" in codes:
        in_scope = scoped_case_queryset(queryset.model.objects.all(), user).values("pk")
        return queryset.filter(own | Q(pk__in=in_scope))
    return queryset.filter(own)


def submission_list_queryset(queryset, user):
    """The Submissions page: what the user reported themselves. A CISO's scope
    lives on the Investigations page, so only the global groups see beyond their own."""
    if not user or not user.is_authenticated:
        return queryset.none()
    if "view_all_submissions" in role_permission_codes(user):
        return queryset
    return queryset.filter(reporter=user)


def can_challenge_submission(user, case) -> bool:
    """The reporter, or a CISO challenging for a user inside their scope."""
    if case.reporter_id == user.id:
        return True
    if "view_scoped_submissions" not in role_permission_codes(user):
        return False
    return scoped_case_queryset(type(case).objects.filter(pk=case.pk), user).exists()


def can_access_submission(user, case) -> bool:
    if case.reporter_id == user.id:
        return True
    return submission_queryset(type(case).objects.filter(pk=case.pk), user).exists()


class CanAccessSubmission(BasePermission):
    """
    Object-level permission (same rule as ``submission_queryset``):
    - reporter can access own submission
    - CERT/Admin can access any submission
    - CISO can access submissions inside their scope
    """

    message = "Not authorized."

    def has_object_permission(self, request, view, obj) -> bool:
        return can_access_submission(request.user, obj)


class CanChallengeSubmission(BasePermission):
    """
    Object-level permission:
    - the reporter can challenge their own submission
    - a CISO can challenge for a user inside their scope
    """

    message = "Not authorized."

    def has_object_permission(self, request, view, obj) -> bool:
        return can_challenge_submission(request.user, obj)
