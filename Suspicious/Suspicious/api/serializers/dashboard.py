from rest_framework import serializers
from dashboard.models import (
    MonthlyCasesSummary,
    MonthlyReporterStats,
    TotalCasesStats,
    UserCasesMonthlyStats,
)


class DashboardSummaryQuerySerializer(serializers.Serializer):
    month = serializers.IntegerField(min_value=1, max_value=12)
    year = serializers.IntegerField(min_value=2000, max_value=2100)
    scope = serializers.CharField(
        required=False,
        allow_blank=False,
        trim_whitespace=True,
        max_length=64,
    )

    def validate(self, attrs):
        # DRF maps a blank optional query param to "absent"; reject it instead.
        if "scope" in self.initial_data and not attrs.get("scope"):
            raise serializers.ValidationError({"scope": "This field may not be blank."})
        return attrs


class DashboardPrefixSerializer(serializers.Serializer):
    label = serializers.CharField()
    value = serializers.IntegerField(min_value=0)


class DashboardScopeSerializer(serializers.Serializer):
    key = serializers.CharField()
    label = serializers.CharField()


class DashboardScopesResponseSerializer(serializers.Serializer):
    default = serializers.CharField()
    options = DashboardScopeSerializer(many=True)


class DashboardOutcomesSerializer(serializers.Serializer):
    safe = serializers.IntegerField(min_value=0)
    inconclusive = serializers.IntegerField(min_value=0)
    suspicious = serializers.IntegerField(min_value=0)
    dangerous = serializers.IntegerField(min_value=0)
    failure = serializers.IntegerField(min_value=0)


class DashboardByTypeSerializer(serializers.Serializer):
    MAIL = serializers.IntegerField(min_value=0)
    FILE = serializers.IntegerField(min_value=0)
    URL = serializers.IntegerField(min_value=0)
    IP = serializers.IntegerField(min_value=0)
    HASH = serializers.IntegerField(min_value=0)
    IOC = serializers.IntegerField(min_value=0)
    UNKNOWN = serializers.IntegerField(min_value=0)


class DashboardSpreadSerializer(serializers.Serializer):
    """Seconds; median and p90 are null when no case could be measured."""
    median = serializers.IntegerField(min_value=0, allow_null=True)
    p90 = serializers.IntegerField(min_value=0, allow_null=True)
    n = serializers.IntegerField(min_value=0)


class DashboardCampaignKpiSerializer(serializers.Serializer):
    count = serializers.IntegerField(min_value=0)
    largest = serializers.IntegerField(min_value=0)
    cases = serializers.IntegerField(min_value=0)


class DashboardTriageSerializer(serializers.Serializer):
    time_to_verdict = DashboardSpreadSerializer()
    time_to_report = DashboardSpreadSerializer()
    finished = serializers.IntegerField(min_value=0)
    handled_without_analyst = serializers.IntegerField(min_value=0)
    challenged = serializers.IntegerField(min_value=0)
    campaigns = DashboardCampaignKpiSerializer()


class DashboardReassessedCaseSerializer(serializers.Serializer):
    case_id = serializers.IntegerField(min_value=1)
    at = serializers.CharField()
    previous = serializers.CharField(allow_blank=True)
    now = serializers.CharField()


class DashboardReassessmentSerializer(serializers.Serializer):
    """Re-analysis of finalised cases: how many were looked at again, how many would change, and how many were raised."""
    rechecked = serializers.IntegerField(min_value=0)
    would_change = serializers.IntegerField(min_value=0)
    escalated = serializers.IntegerField(min_value=0)
    recent = DashboardReassessedCaseSerializer(many=True)


class DashboardPreviousSerializer(serializers.Serializer):
    reports = serializers.IntegerField(min_value=0)
    outcomes = DashboardOutcomesSerializer()
    triage = DashboardTriageSerializer()


class DashboardTrendPointSerializer(serializers.Serializer):
    week_start = serializers.CharField()
    reports = serializers.IntegerField(min_value=0)


class DashboardSummaryResponseSerializer(serializers.Serializer):
    month = serializers.IntegerField(min_value=1, max_value=12)
    year = serializers.IntegerField(min_value=1)
    scope = DashboardScopeSerializer()
    reports = serializers.IntegerField(min_value=0)
    outcomes = DashboardOutcomesSerializer()
    in_progress = serializers.IntegerField(min_value=0)
    by_type = DashboardByTypeSerializer()
    reporters = serializers.IntegerField(min_value=0)
    exercises = serializers.IntegerField(min_value=0, default=0)
    new_users = serializers.IntegerField(min_value=0)
    triage = DashboardTriageSerializer()
    reassessment = DashboardReassessmentSerializer()
    previous = DashboardPreviousSerializer()
    trend = DashboardTrendPointSerializer(many=True)
    top_reporters = DashboardPrefixSerializer(many=True, allow_null=True)


class MonthlyCasesSummaryAggregateSerializer(serializers.Serializer):
    month = serializers.IntegerField(min_value=1, max_value=12)
    year = serializers.IntegerField(min_value=1)
    suspicious_cases = serializers.IntegerField(min_value=0)
    inconclusive_cases = serializers.IntegerField(min_value=0)
    failure_cases = serializers.IntegerField(min_value=0)
    dangerous_cases = serializers.IntegerField(min_value=0)
    safe_cases = serializers.IntegerField(min_value=0)
    challenged_cases = serializers.IntegerField(min_value=0)
    allow_listed_cases = serializers.IntegerField(min_value=0)
    uncategorized_cases = serializers.IntegerField(min_value=0)
    spam_cases = serializers.IntegerField(min_value=0)
    newsletter_cases = serializers.IntegerField(min_value=0)
    classic_phishing_cases = serializers.IntegerField(min_value=0)
    clone_cases = serializers.IntegerField(min_value=0)
    blackmail_cases = serializers.IntegerField(min_value=0)
    whaling_cases = serializers.IntegerField(min_value=0)
    internal_cases = serializers.IntegerField(min_value=0)
    external_cases = serializers.IntegerField(min_value=0)


class UserCasesMonthlyStatsAggregateRowSerializer(serializers.Serializer):
    username = serializers.CharField()
    month = serializers.IntegerField(min_value=1, max_value=12)
    year = serializers.IntegerField(min_value=1)
    total_cases = serializers.IntegerField(min_value=0)
    total_safe = serializers.IntegerField(min_value=0)
    total_dangerous = serializers.IntegerField(min_value=0)
    total_suspicious = serializers.IntegerField(min_value=0)
    total_inconclusive = serializers.IntegerField(min_value=0)
    total_failure = serializers.IntegerField(min_value=0)
    total_uncategorized = serializers.IntegerField(min_value=0)
    total_spam = serializers.IntegerField(min_value=0)
    total_newsletter = serializers.IntegerField(min_value=0)
    total_classic_phishing = serializers.IntegerField(min_value=0)
    total_clone = serializers.IntegerField(min_value=0)
    total_blackmail = serializers.IntegerField(min_value=0)
    total_whaling = serializers.IntegerField(min_value=0)
    total_internal = serializers.IntegerField(min_value=0)
    total_external = serializers.IntegerField(min_value=0)
    total_challenged = serializers.IntegerField(min_value=0)
    total_allow_listed = serializers.IntegerField(min_value=0)


class MonthlyCasesSummarySerializer(serializers.ModelSerializer):
    class Meta:
        model = MonthlyCasesSummary
        fields = "__all__"


class MonthlyReporterStatsSerializer(serializers.ModelSerializer):
    class Meta:
        model = MonthlyReporterStats
        fields = "__all__"


class TotalCasesStatsSerializer(serializers.ModelSerializer):
    class Meta:
        model = TotalCasesStats
        fields = "__all__"


class UserCasesMonthlyStatsSerializer(serializers.ModelSerializer):
    user = serializers.StringRelatedField(read_only=True)

    class Meta:
        model = UserCasesMonthlyStats
        fields = [
            "id",
            "user",
            "month",
            "year",
            "total_cases",
            "suspicious_cases",
            "inconclusive_cases",
            "failure_cases",
            "dangerous_cases",
            "safe_cases",
            "challenged_cases",
            "allow_listed_cases",
            "uncategorized_cases",
            "spam_cases",
            "newsletter_cases",
            "classic_phishing_cases",
            "clone_cases",
            "blackmail_cases",
            "whaling_cases",
            "internal_cases",
            "external_cases",
            "creation_date",
            "last_update",
        ]
