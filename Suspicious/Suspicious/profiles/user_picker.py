"""How a user is shown in the Django admin: pickers, search and the user list.

Usernames here are mail addresses, so a picker that only showed the username gave a few hundred identical-looking
lines. The label adds the person's name and groups, search reaches the name and the address, and the user list can
be filtered by group, region and active flag.
"""
from django.contrib import admin
from django.contrib.admin.views.autocomplete import AutocompleteJsonView
from django.contrib.auth.admin import UserAdmin
from django.contrib.auth.models import User
from django import forms

_GROUP_LIMIT = 3


def user_label(user) -> str:
    """"Jordan Kim (jordan.kim@x.test) · CERT, Admin": the name when there is one, the groups when they are loaded.

    Groups are read only from a prefetch, never queried here, so a long list of users costs no extra query per line.
    """
    name = user.get_full_name().strip()
    label = f"{name} ({user.get_username()})" if name else user.get_username()
    cache = getattr(user, "_prefetched_objects_cache", {})
    if "groups" in cache:
        groups = sorted(g.name for g in cache["groups"])[:_GROUP_LIMIT]
        if groups:
            label += " · " + ", ".join(groups)
    return label


class UserChoiceField(forms.ModelChoiceField):
    """A user select whose lines read with the person's name."""

    def label_from_instance(self, obj):
        return user_label(obj)


class UserAutocompleteView(AutocompleteJsonView):
    """The admin's autocomplete answers, with a readable line for a user instead of the bare username."""

    def serialize_result(self, obj, to_field_name):
        result = super().serialize_result(obj, to_field_name)
        if isinstance(obj, User):
            result["text"] = user_label(obj)
        return result


class PickerUserAdmin(UserAdmin):
    """The stock user admin, with the name and the groups in the list, filters that fit a CERT, and a search that
    reaches the address and the name (so it can feed the autocomplete of every other admin)."""

    list_display = ("username", "get_full_name", "email", "is_active", "group_names")
    list_filter = ("is_active", "is_staff", "is_superuser", "groups", "userprofile__region")
    search_fields = ("username", "first_name", "last_name", "email")

    def get_queryset(self, request):
        return super().get_queryset(request).select_related("userprofile").prefetch_related("groups")

    @admin.display(description="Groups")
    def group_names(self, obj):
        return ", ".join(sorted(g.name for g in obj.groups.all())) or "-"


def install(site=None):
    """Put PickerUserAdmin in place of the stock user admin, and serve the autocomplete with UserAutocompleteView
    (Django lets a site choose its autocomplete view)."""
    site = site or admin.site
    if site.is_registered(User):
        site.unregister(User)
    site.register(User, PickerUserAdmin)
    site.autocomplete_view = lambda request: UserAutocompleteView.as_view(admin_site=site)(request)
