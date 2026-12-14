from django.contrib import admin

from ai_model.admin import ReadOnlyAdmin

from .models import Workflow, WorkflowRun, WorkflowStep, WorkflowVersion


class CaseOwnedAdmin(ReadOnlyAdmin):
    """Read only, but a run goes with its case: refusing the delete here would make the case undeletable."""

    def has_delete_permission(self, request, obj=None):
        return super(ReadOnlyAdmin, self).has_delete_permission(request, obj)


@admin.register(Workflow)
class WorkflowAdmin(ReadOnlyAdmin):
    list_display = ("name", "subject", "current")


@admin.register(WorkflowVersion)
class WorkflowVersionAdmin(ReadOnlyAdmin):
    list_display = ("workflow", "number", "published_at", "published_by")


@admin.register(WorkflowRun)
class WorkflowRunAdmin(CaseOwnedAdmin):
    list_display = ("id", "case", "mode", "state", "level", "current_result", "created_at")
    list_filter = ("state", "level")


@admin.register(WorkflowStep)
class WorkflowStepAdmin(CaseOwnedAdmin):
    list_display = ("run", "position", "block", "status", "way")
