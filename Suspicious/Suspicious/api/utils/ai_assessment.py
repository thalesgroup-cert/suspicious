from api.permissions.submissions import has_elevated_view
from ai_model.presentation import present_assessment
from connectors.delivery import get_state
from connectors.registry import registry


def viewer_is_elevated(case, request) -> bool:
    """has_elevated_view, answered once per request and case (the serializers ask twice)."""
    if request is None:
        return False
    cache = request.__dict__.setdefault("_elevated_view", {})
    if case.pk not in cache:
        cache[case.pk] = has_elevated_view(request.user, case)
    return cache[case.pk]


def ai_assessment_for(case, request=None, *, viewer=None, elevated: bool | None = None):
    """The case's AI assessment payload, or None while the ai_model connector is off
    or there is no viewer/elevation context (preserving None when request is None
    unless viewer or elevated is explicitly provided, e.g. from a Celery worker)."""
    if request is None and viewer is None and elevated is None:
        return None
    if "ai_model" not in registry.names() or not get_state("ai_model").enabled:
        return None

    user = viewer if viewer is not None else (request.user if request is not None else None)
    if elevated is not None:
        is_elevated = bool(elevated)
    elif request is not None:
        is_elevated = viewer_is_elevated(case, request)
    elif user is not None:
        is_elevated = has_elevated_view(user, case)
    else:
        is_elevated = False

    return present_assessment(case, user, elevated=is_elevated)
