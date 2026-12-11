import django_filters
from django import forms
from drf_spectacular.utils import extend_schema_field
from dashboard.models import MonthlyCasesSummary, MonthlyReporterStats, TotalCasesStats

MIN_YEAR, MAX_YEAR = 2000, 2100


@extend_schema_field({"type": "integer", "minimum": 1, "maximum": 12})
class _MonthFilter(django_filters.NumberFilter):
    field_class = forms.IntegerField

    def __init__(self, **kw):
        super().__init__(field_name="creation_date", lookup_expr="month", min_value=1, max_value=12, **kw)


@extend_schema_field({"type": "integer", "minimum": MIN_YEAR, "maximum": MAX_YEAR})
class _YearFilter(django_filters.NumberFilter):
    field_class = forms.IntegerField

    def __init__(self, **kw):
        super().__init__(field_name="creation_date", lookup_expr="year", min_value=MIN_YEAR, max_value=MAX_YEAR, **kw)


class MonthlyCasesSummaryFilter(django_filters.FilterSet):
    month = _MonthFilter()
    year = _YearFilter()

    class Meta:
        model = MonthlyCasesSummary
        fields = ['id', 'month', 'year']

class MonthlyReporterStatsFilter(django_filters.FilterSet):
    month = _MonthFilter()
    year = _YearFilter()

    class Meta:
        model = MonthlyReporterStats
        fields = ['id', 'month', 'year']
class TotalCasesStatsFilter(django_filters.FilterSet):
    month = _MonthFilter()
    year = _YearFilter()

    class Meta:
        model = TotalCasesStats
        fields = ['id', 'month', 'year']
