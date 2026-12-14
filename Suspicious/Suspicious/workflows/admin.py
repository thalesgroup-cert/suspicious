from django.contrib import admin

from ai_model.admin import ReadOnlyAdmin

from .models import Workflow, WorkflowRun, WorkflowStep, WorkflowVersion


@admin.register(Workflow)
class WorkflowAdmin(ReadOnlyAdmin):
    list_display = ("name", "subject", "current")


@admin.register(WorkflowVersion)
class WorkflowVersionAdmin(ReadOnlyAdmin):
    list_display = ("workflow", "number", "published_at", "published_by")


@admin.register(WorkflowRun)
class WorkflowRunAdmin(ReadOnlyAdmin):
    list_display = ("id", "case", "mode", "state", "level", "current_result", "created_at")
    list_filter = ("state", "level")


@admin.register(WorkflowStep)
class WorkflowStepAdmin(ReadOnlyAdmin):
    list_display = ("run", "position", "block", "status", "way")
