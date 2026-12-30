import logging

from django.http import StreamingHttpResponse
from django.shortcuts import get_object_or_404
from django.utils import timezone
from jinja2.exceptions import SecurityError, TemplateError, TemplateSyntaxError
from rest_framework.parsers import FormParser, JSONParser, MultiPartParser
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from api.storage import open_chunks
from api.permissions.submissions import CanAccessSubmission, submission_queryset
from api.serializers.profile import (
    AppearanceSerializer,
    CISOProfileSerializer,
    PreferencesSerializer,
    SemanticColorsSerializer,
    UserProfileSerializer,
)
from api.utils.ai_assessment import viewer_is_elevated
from api.utils.case_report_context import (
    build_markdown_template_context,
    build_sample_preview_context,
)
from api.utils.case_report_jinja import (
    MAX_TEMPLATE_BYTES,
    TemplateResolver,
    TemplateSecurityError,
    render_template_string,
    validate_template_ast,
)
from api.utils.case_report_model import build_case_report
from case_handler.models import Case
from common.storage import StoreError, get_store
from profiles.models import CISOProfile, UserProfile, UserReportTemplate
from profiles.profiles_utils.avatar_storage import (
    avatar_bucket,
    signed_avatar_key,
    AVATAR_MAX_BYTES,
    InvalidAvatarImage,
    delete_avatar,
    process_avatar_image,
    store_avatar,
)
from profiles.profiles_utils.template_storage import (
    InvalidReportTemplate,
    delete_user_template,
    load_user_template,
    store_user_template,
    validate_template_payload,
)

logger = logging.getLogger(__name__)


def _get_profile(user):
    """
    Returns (profile_instance, serializer_class).
    Creates a UserProfile on first access if neither profile exists.
    """
    try:
        return user.cisoprofile, CISOProfileSerializer
    except CISOProfile.DoesNotExist:
        pass

    profile, _ = UserProfile.objects.get_or_create(user=user)
    return profile, UserProfileSerializer


# GET / PATCH /api/profile/

class ProfileView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        profile, SerializerClass = _get_profile(request.user)
        return Response(SerializerClass(profile).data)

    def patch(self, request):
        profile, SerializerClass = _get_profile(request.user)
        serializer = SerializerClass(profile, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(serializer.data)


class AppearanceView(APIView):
    permission_classes = [IsAuthenticated]

    def patch(self, request):
        profile, ProfileSerializerClass = _get_profile(request.user)
        serializer = AppearanceSerializer(data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        serializer.update(profile, serializer.validated_data)

        return Response(ProfileSerializerClass(profile).data)


class PreferencesView(APIView):
    permission_classes = [IsAuthenticated]

    def patch(self, request):
        profile, ProfileSerializerClass = _get_profile(request.user)
        serializer = PreferencesSerializer(data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        serializer.update(profile, serializer.validated_data)

        return Response(ProfileSerializerClass(profile).data)


class SemanticColorsView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        profile, _ = _get_profile(request.user)
        return Response({"semantic_colors": profile.get_semantic_colors()})

    def patch(self, request):
        profile, ProfileSerializerClass = _get_profile(request.user)
        serializer = SemanticColorsSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.update(profile, serializer.validated_data)

        return Response(
            {
                "semantic_colors": profile.get_semantic_colors(),
                "profile": ProfileSerializerClass(profile).data,
            }
        )


class ResetSemanticColorsView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        from profiles.models import DEFAULT_SEMANTIC_COLORS
        import copy

        profile, ProfileSerializerClass = _get_profile(request.user)
        profile.semantic_colors = copy.deepcopy(DEFAULT_SEMANTIC_COLORS)
        profile.save(update_fields=["semantic_colors", "last_update"])

        return Response(
            {
                "semantic_colors": profile.get_semantic_colors(),
                "profile": ProfileSerializerClass(profile).data,
            }
        )


# GET /api/profile/avatar/file/?token=

class AvatarFileView(APIView):
    """An <img> sends no token header: the signed address, made for a signed-in viewer, is the permission."""

    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_classes = []  # a list of people is many images; the address cannot be guessed

    def get(self, request):
        key = signed_avatar_key(request.query_params.get("token", ""))
        if not key:
            return Response(status=404)
        try:
            chunks = open_chunks(get_store(), avatar_bucket(), key)
        except StoreError as exc:
            return Response(status=404 if exc.code == "not_found" else 503)
        except Exception:  # noqa: BLE001  # the client or its secrets cannot be set up
            return Response(status=503)
        response = StreamingHttpResponse(chunks, content_type="image/jpeg")
        response["X-Content-Type-Options"] = "nosniff"
        response["Cache-Control"] = "private, max-age=3600"
        return response


# POST /api/profile/avatar/upload/

class AvatarUploadView(APIView):
    permission_classes = [IsAuthenticated]
    parser_classes = [MultiPartParser]

    def post(self, request):
        upload = request.FILES.get("avatar")
        if upload is None:
            return Response({"detail": "No file provided."}, status=400)

        if upload.size > AVATAR_MAX_BYTES:
            return Response(
                {
                    "detail": f"File too large: {upload.size} bytes (max {AVATAR_MAX_BYTES})"
                },
                status=400,
            )

        try:
            processed = process_avatar_image(
                content_type=upload.content_type,
                size=upload.size,
                raw=upload.read(),
            )
        except InvalidAvatarImage:
            logger.exception(
                "avatar process_avatar_image failed validation for user_id=%s",
                request.user.id,
            )
            return Response({"detail": "Invalid avatar image."}, status=400)

        profile, SerializerClass = _get_profile(request.user)
        old_avatar = profile.avatar or {}

        try:
            key = store_avatar(request.user.id, processed)
        except Exception:
            logger.exception(
                "avatar store_avatar failed for user_id=%s", request.user.id
            )
            return Response(
                {"detail": "Avatar storage is unavailable."}, status=502
            )

        if old_avatar.get("style") == "upload" and old_avatar.get("seed"):
            delete_avatar(old_avatar["seed"])

        profile.avatar = {"style": "upload", "seed": key}
        profile.save(update_fields=["avatar", "last_update"])

        return Response(SerializerClass(profile).data)


def _extract_uploaded_template(request) -> tuple[bytes | str | None, str | None]:
    """Extract raw template content (file upload or JSON string) and optional filename."""
    upload = request.FILES.get("file") or request.FILES.get("template")
    if upload is not None:
        if upload.size and upload.size > MAX_TEMPLATE_BYTES:
            raise InvalidReportTemplate(
                f"Template too large: {upload.size} bytes (maximum {MAX_TEMPLATE_BYTES} bytes)."
            )
        return upload.read(MAX_TEMPLATE_BYTES + 1), getattr(upload, "name", None)

    raw_content = request.data.get("content")
    if raw_content is None:
        raw_content = request.data.get("template")
    name = request.data.get("name")
    return raw_content, (str(name).strip()[:120] if name else None)


def _parse_bool(value, *, default: bool = True) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "1", "yes", "on"):
            return True
        if lowered in ("false", "0", "no", "off"):
            return False
    return bool(value)


def _serialize_user_template(record: UserReportTemplate, content: str | None, *, effective_source: str) -> dict:
    payload = {
        "configured": True,
        "name": record.name,
        "sha256": record.sha256,
        "size_bytes": record.size_bytes,
        "is_active": record.is_active,
        "created_at": record.created_at.isoformat() if record.created_at else None,
        "updated_at": record.updated_at.isoformat() if record.updated_at else None,
        "effective_source": effective_source,
    }
    if content is not None:
        payload["content"] = content
    return payload


# GET / PUT / PATCH / DELETE /api/profile/report-template/

class UserReportTemplateView(APIView):
    """Manage the authenticated user's personal Jinja2 Markdown report template (Option B)."""

    permission_classes = [IsAuthenticated]
    parser_classes = [JSONParser, MultiPartParser, FormParser]

    def get(self, request):
        record = UserReportTemplate.objects.filter(user=request.user).first()
        effective = TemplateResolver().resolve(viewer=request.user, fallback_on_error=True)
        if record is None:
            return Response(
                {
                    "configured": False,
                    "is_active": False,
                    "effective_source": effective.origin,
                }
            )

        try:
            content = load_user_template(
                request.user.id,
                record.object_key,
                expected_sha256=record.sha256 or None,
            )
        except Exception as exc:
            logger.warning(
                "report_template load failed for user_id=%s (%s)",
                request.user.id,
                exc,
            )
            return Response(
                {"detail": "Stored report template is unreadable or unavailable."},
                status=502,
            )

        return Response(
            _serialize_user_template(record, content, effective_source=effective.origin)
        )

    def put(self, request):
        try:
            raw_content, uploaded_name = _extract_uploaded_template(request)
            if raw_content is None:
                return Response(
                    {"detail": "Template 'content' or uploaded 'file' is required."},
                    status=400,
                )
            text, _raw_bytes, _digest = validate_template_payload(raw_content)
            validate_template_ast(text)
            # Smoke-test rendering against deterministic sample data to catch immediate sandbox violations.
            render_template_string(text, build_sample_preview_context(elevated=False))
        except (InvalidReportTemplate, TemplateSecurityError, SecurityError) as exc:
            return Response({"detail": str(exc)}, status=400)
        except TemplateSyntaxError as exc:
            return Response(
                {"detail": f"Jinja2 syntax error on line {exc.lineno}: {exc.message}", "line": exc.lineno},
                status=400,
            )
        except TemplateError as exc:
            return Response({"detail": f"Template rendering error: {exc}"}, status=400)
        except Exception as exc:  # a template's own runtime error (1/0, bad types) is the author's to fix
            return Response({"detail": f"Template rendering error: {type(exc).__name__}: {exc}"}, status=400)

        existing = UserReportTemplate.objects.filter(user=request.user).first()
        old_key = existing.object_key if existing is not None else None

        try:
            stored = store_user_template(request.user.id, text)
        except Exception:
            logger.exception("store_user_template failed for user_id=%s", request.user.id)
            return Response({"detail": "Template storage is unavailable."}, status=502)

        is_active = _parse_bool(request.data.get("is_active"), default=True)
        chosen_name = (
            str(request.data.get("name") or "").strip()[:120]
            or uploaded_name
            or (existing.name if existing else "custom_report.md.j2")
        )

        record, _created = UserReportTemplate.objects.update_or_create(
            user=request.user,
            defaults={
                "name": chosen_name,
                "object_key": stored.object_key,
                "sha256": stored.sha256,
                "size_bytes": stored.size_bytes,
                "is_active": is_active,
            },
        )
        if old_key and old_key != stored.object_key:
            delete_user_template(request.user.id, old_key)

        effective = TemplateResolver().resolve(viewer=request.user, fallback_on_error=True)
        return Response(
            _serialize_user_template(record, text, effective_source=effective.origin),
            status=200,
        )

    def patch(self, request):
        record = UserReportTemplate.objects.filter(user=request.user).first()
        if record is None:
            return Response({"detail": "No custom report template configured."}, status=404)

        update_fields = ["updated_at"]
        if "is_active" in request.data:
            record.is_active = _parse_bool(request.data.get("is_active"), default=record.is_active)
            update_fields.append("is_active")
        if "name" in request.data and str(request.data.get("name") or "").strip():
            record.name = str(request.data.get("name")).strip()[:120]
            update_fields.append("name")
        record.save(update_fields=update_fields)

        effective = TemplateResolver().resolve(viewer=request.user, fallback_on_error=True)
        return Response(
            _serialize_user_template(record, None, effective_source=effective.origin)
        )

    def delete(self, request):
        record = UserReportTemplate.objects.filter(user=request.user).first()
        if record is not None:
            old_key = record.object_key
            record.delete()
            delete_user_template(request.user.id, old_key)
        return Response(status=204)


# POST /api/profile/report-template/preview/

class UserReportTemplatePreviewView(APIView):
    """Validate AST/sandbox rules and preview Markdown rendering without persisting."""

    permission_classes = [IsAuthenticated]
    parser_classes = [JSONParser, MultiPartParser, FormParser]

    def post(self, request):
        try:
            raw_content, _uploaded_name = _extract_uploaded_template(request)
            if raw_content is not None:
                template_text, _raw_bytes, _digest = validate_template_payload(raw_content)
            else:
                resolved = TemplateResolver().resolve(
                    viewer=request.user,
                    fallback_on_error=False,
                )
                template_text = resolved.source
            validate_template_ast(template_text)
        except (InvalidReportTemplate, TemplateSecurityError, SecurityError) as exc:
            return Response({"detail": str(exc)}, status=400)
        except TemplateSyntaxError as exc:
            return Response(
                {"detail": f"Jinja2 syntax error on line {exc.lineno}: {exc.message}", "line": exc.lineno},
                status=400,
            )

        raw_case_id = request.data.get("case_id")
        case_id: int | None = None
        if raw_case_id not in (None, ""):
            try:
                case_id = int(raw_case_id)
            except (TypeError, ValueError):
                return Response({"detail": "Invalid 'case_id'."}, status=400)

            case = get_object_or_404(
                submission_queryset(
                    Case.objects.select_related(
                        "reporter",
                        "fileOrMail__mail",
                        "fileOrMail__file__linked_hash",
                        "nonFileIocs__url",
                        "nonFileIocs__ip",
                        "nonFileIocs__hash",
                        "observable_group",
                        "ai_assessment",
                        "campaign_membership__campaign",
                    ),
                    request.user,
                ),
                pk=case_id,
            )
            if not CanAccessSubmission().has_object_permission(request, self, case):
                return Response({"detail": "Not found."}, status=404)

            elevated = viewer_is_elevated(case, request)
            report = build_case_report(case, request, now=timezone.now())
            context = build_markdown_template_context(
                case,
                report,
                viewer=request.user,
                elevated=elevated,
                template_source="preview",
            )
        else:
            elevated = bool(request.user.is_staff or request.user.is_superuser)
            context = build_sample_preview_context(elevated=elevated)

        try:
            rendered = render_template_string(template_text, context)
        except (TemplateSecurityError, SecurityError) as exc:
            return Response({"detail": str(exc)}, status=400)
        except TemplateSyntaxError as exc:
            return Response(
                {"detail": f"Jinja2 syntax error on line {exc.lineno}: {exc.message}", "line": exc.lineno},
                status=400,
            )
        except TemplateError as exc:
            return Response({"detail": f"Template rendering error: {exc}"}, status=400)
        except Exception as exc:  # a template's own runtime error (1/0, bad types) is the author's to fix
            return Response({"detail": f"Template rendering error: {type(exc).__name__}: {exc}"}, status=400)

        return Response(
            {
                "markdown": rendered,
                "size_bytes": len(rendered.encode("utf-8")),
                "case_id": case_id,
            }
        )
