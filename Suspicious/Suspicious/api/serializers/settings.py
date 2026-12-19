from __future__ import annotations

from decimal import Decimal

from rest_framework import serializers

from connectors.contrib.pattern_watch.matcher import clean_conditions, validate_rule
from settings.models import EmailFeederState, ListChangeLog, WatchRule
from profiles.models import CISOProfile
from cortex_job.models import Analyzer


class SettingsListItemSerializer(serializers.Serializer):
    id = serializers.CharField()
    value = serializers.CharField()
    created_at = serializers.DateTimeField()
    added_by = serializers.CharField(allow_null=True)
    include_subdomains = serializers.BooleanField(required=False)


class SettingsListItemPatchSerializer(serializers.Serializer):
    include_subdomains = serializers.BooleanField(required=False)


class ListChangeLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = ListChangeLog
        fields = ["id", "value", "action", "username", "created_at"]


class SettingsListBulkCreateSerializer(serializers.Serializer):
    values = serializers.ListField(
        # ListChangeLog.value is 512 chars: a longer entry would 500 the create instead of answering 400.
        child=serializers.CharField(max_length=512),
        allow_empty=False,
    )

    def validate_values(self, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        seen: set[str] = set()

        for raw in values:
            value = str(raw).strip()
            if not value:
                continue
            if value in seen:
                continue
            seen.add(value)
            cleaned.append(value)

        if not cleaned:
            raise serializers.ValidationError("No valid values provided.")

        return cleaned


class EmailFeederStateSerializer(serializers.ModelSerializer):
    enabled = serializers.BooleanField(source="is_running")

    class Meta:
        model = EmailFeederState
        fields = ["enabled", "updated_at"]


class EmailFeederStateUpdateSerializer(serializers.Serializer):
    enabled = serializers.BooleanField()


class AnalyzerSettingsSerializer(serializers.ModelSerializer):
    class Meta:
        model = Analyzer
        fields = ["id", "name", "weight", "tier", "analyzer_cortex_id", "is_active"]


class AnalyzerUpdateSerializer(serializers.Serializer):
    weight = serializers.DecimalField(
        max_digits=3,
        decimal_places=1,
        min_value=Decimal("0.0"),
        max_value=Decimal("1.0"),
        required=False,
    )
    tier = serializers.IntegerField(min_value=1, max_value=3, required=False)

    def validate_weight(self, value: Decimal) -> Decimal:
        return value.quantize(Decimal("0.1"))

    def validate(self, attrs):
        if "weight" not in attrs and "tier" not in attrs:
            raise serializers.ValidationError("Provide 'weight' and/or 'tier'.")
        return attrs


class CISOUserSerializer(serializers.ModelSerializer):
    username = serializers.CharField(source="user.username", read_only=True)
    email = serializers.CharField(source="user.email", read_only=True)

    class Meta:
        model = CISOProfile
        fields = [
            "id",
            "username",
            "email",
            "function",
            "gbu",
            "country",
            "region",
            "scope",
            "creation_date",
            "last_update",
        ]

class WatcherDomainListItemSerializer(serializers.Serializer):
    id = serializers.CharField()
    value = serializers.CharField()
    created_at = serializers.DateTimeField()

class WatchRuleSerializer(serializers.ModelSerializer):
    added_by = serializers.CharField(source="user.username", read_only=True, default=None)
    created_at = serializers.DateTimeField(source="creation_date", read_only=True)

    hit_count = serializers.IntegerField(read_only=True, default=0)  # annotated by the views
    last_hit = serializers.DateTimeField(read_only=True, default=None)

    class Meta:
        model = WatchRule
        fields = ["id", "name", "pattern", "is_regex", "fields", "conditions", "enabled", "added_by", "created_at",
                  "hit_count", "last_hit"]

    def validate(self, attrs):
        inst = self.instance
        pattern = attrs.get("pattern", inst.pattern if inst else "")
        is_regex = attrs.get("is_regex", inst.is_regex if inst else False)
        fields = attrs.get("fields", inst.fields if inst else [])
        problem = validate_rule(pattern, is_regex, fields)
        if problem:
            raise serializers.ValidationError({"pattern": problem})
        if "conditions" in attrs:
            problem, attrs["conditions"] = clean_conditions(attrs["conditions"])
            if problem:
                raise serializers.ValidationError({"conditions": problem})
        return attrs


class WatchRuleTrySerializer(serializers.Serializer):
    """A rule as written in the form, to run on one past case."""

    pattern = serializers.CharField(trim_whitespace=False)
    is_regex = serializers.BooleanField(default=False)
    fields_ = serializers.ListField(child=serializers.CharField(), default=list)
    conditions = serializers.JSONField(default=dict)
    case_id = serializers.IntegerField(min_value=1)

    def get_fields(self):
        declared = super().get_fields()
        declared["fields"] = declared.pop("fields_")  # "fields" is taken on the class
        return declared

    def validate(self, attrs):
        problem = validate_rule(attrs["pattern"], attrs["is_regex"], attrs["fields"])
        if problem:
            raise serializers.ValidationError({"pattern": problem})
        problem, attrs["conditions"] = clean_conditions(attrs["conditions"])
        if problem:
            raise serializers.ValidationError({"conditions": problem})
        return attrs
