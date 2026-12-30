from django.urls import path
from drf_spectacular.views import SpectacularAPIView, SpectacularSwaggerView

from api.views import ai_model as ai
from api.views.storage_status import StorageTestView, StorageView
from api.views.auth import LoginView, LogoutView, MeView
from api.views.campaign_detail import CampaignDetailView
from api.views.campaigns import (
    CampaignClassificationCountsView,
    CampaignMailVolumeView,
    CampaignNeighboursView,
    CampaignPcaView,
    CampaignSummaryView,
)
from api.views.case_assistant import CaseQuestionView
from api.views.case_report import CaseReportMarkdownView, CaseReportOcsfView, CaseReportView
from api.views.case_screenshot import CaseScreenshotView
from api.views.challenge import CaseChallengeTokenView
from api.views.comments import CaseCommentListCreateView
from api.views.consistency_review import ConsistencyReviewListView, ConsistencyReviewMarkView
from api.views.dashboard import (
    DashboardScopesView,
    DashboardSummaryView,
    MonthlyCasesSummaryAggregateView,
    MonthlyCasesSummaryListView,
    MonthlyReporterStatsListView,
    TotalCasesStatsListView,
    UserCasesMonthlyStatsAggregateView,
    UserCasesMonthlyStatsDetailView,
    UserCasesMonthlyStatsListView,
)
from api.views.downloads import DownloadCaseArchiveView
from api.views.home import HomeSummaryView
from api.views.feeder_health import FeederHealthView
from api.views.feeder_upload import CommitView, FeederStorageView, UploadLinksView
from api.views.health import HealthView
from api.views.mail_preview import MailPreviewView
from api.views.investigations import (
    InvestigationDetailsView,
    InvestigationExerciseView,
    InvestigationBulkRedoView,
    InvestigationBulkVerdictView,
    InvestigationGlobalEditView,
    InvestigationListView,
    InvestigationRedoAnalysisView,
)
from api.views.profile import (
    ProfileView,
    AppearanceView,
    AvatarUploadView, AvatarFileView,
    PreferencesView,
    SemanticColorsView,
    ResetSemanticColorsView,
    UserReportTemplateView,
    UserReportTemplatePreviewView,
)
from api.views.settings import (
    AnalysisOptionListView,
    AnalysisOptionView,
    BrandingImageView,
    BrandingListView,
    AnalyzerSettingsDetailView,
    AnalyzerSettingsListView,
    EmailFeederSettingsView,
    SettingsListHistoryView,
    SettingsListItemDeleteView,
    SettingsListView,
    WatchRuleDetailView,
    WatchRuleListView,
    WatchRuleTryView,
)
from api.views.blocklist import BlocklistView
from api.views.operations import OperationsAnalyzersView
from api.views.submit import (
    SubmitConfigView,
    SubmitFileView,
    SubmitIndicatorsView,
    SubmitIocFileExtractView,
    SubmitOtherView,
    SubmitUrlView,
)
from api.views.submissions import (
    SubmissionChallengeView,
    SubmissionDetailsView,
    SubmissionListView,
    SubmissionTicketView,
    SubmissionVerdictView,
    SubmissionDomainContextView,
)
from api.views.sign_in import SignInTestView, SignInView
from api.views.oidc import OIDCCallbackView, OIDCLoginView, OIDCStatusView
from api.views.cortex_webhook import ConnectorWebhookView, CortexWebhookView
from api.views.config import ServiceConfigView
from api.views.connectors import (
    ConnectorConfigView,
    ConnectorDeliveriesView,
    ConnectorListView,
    ConnectorStateView,
    ConnectorTestView,
    EnabledConnectorsView,
)
from api.views.lookup import ObservableLookupView
from api.views.mailboxes import FeederOptionsView, MailboxListView, MailboxTestView, MailboxView
from api.views.outgoing_mail import OutgoingMailTestView, OutgoingMailView
from api.views.url_analysis import SubmissionUrlAnalyzeView
from api.views.ioc_findings import FindingReviewView, FindingsView
from api.views.workflow_run import WorkflowRunView
from api.views.yara_rules import YaraRuleDetailView, YaraRuleListView, YaraRuleTryView
from api.views.workflows import (
    WorkflowBlocksView,
    WorkflowDetailView,
    WorkflowDraftView,
    WorkflowListView,
    WorkflowPublishView,
    WorkflowReplayStatusView,
    WorkflowReplayView,
    WorkflowTryPastedView,
    WorkflowTryView,
    WorkflowUseView,
    WorkflowVersionView,
)

urlpatterns = [
    path("schema/", SpectacularAPIView.as_view(), name="schema"),
    path("docs/", SpectacularSwaggerView.as_view(url_name="schema"), name="swagger-ui"),

    path("auth/login/", LoginView.as_view(), name="login"),
    path("auth/logout/", LogoutView.as_view(), name="logout"),
    path("auth/me/", MeView.as_view(), name="me"),

    path("oidc/status/",   OIDCStatusView.as_view(),   name="oidc-status"),
    path("oidc/login/",    OIDCLoginView.as_view(),    name="oidc-login"),
    path("oidc/callback/", OIDCCallbackView.as_view(), name="oidc-callback"),

    path("stats/monthly-cases/", MonthlyCasesSummaryListView.as_view(), name="monthly-cases-list"),
    path("stats/monthly-cases/aggregate/", MonthlyCasesSummaryAggregateView.as_view(), name="monthly-cases-aggregate"),
    path("stats/monthly-reporters/", MonthlyReporterStatsListView.as_view(), name="monthly-reporters-list"),
    path("stats/total-cases/", TotalCasesStatsListView.as_view(), name="total-cases-list"),

    path("stats/user-cases/", UserCasesMonthlyStatsListView.as_view(), name="user-cases-list"),
    path("stats/user-cases/<int:pk>/", UserCasesMonthlyStatsDetailView.as_view(), name="user-cases-detail"),
    path("stats/user-cases/aggregate/", UserCasesMonthlyStatsAggregateView.as_view(), name="user-cases-aggregate"),

    path("cases/<int:case_id>/download/", DownloadCaseArchiveView.as_view(), name="case-download"),
    path("cases/<int:case_id>/mail-preview.png", MailPreviewView.as_view(), name="case-mail-preview"),
    path("cases/<int:case_id>/screenshot.png", CaseScreenshotView.as_view(), name="case-screenshot"),
    path("cases/<int:case_id>/challenge/<str:token>/", CaseChallengeTokenView.as_view(), name="case-challenge"),
    path("cases/<int:case_id>/challenge/", CaseChallengeTokenView.as_view(), name="case-challenge-legacy"),
    path("cases/<int:case_id>/comments/", CaseCommentListCreateView.as_view(), name="case-comments"),
    path("cases/<int:case_id>/report/", CaseReportView.as_view(), name="case-report"),
    path("cases/<int:case_id>/report.md", CaseReportMarkdownView.as_view(), name="case-report-markdown"),
    path("cases/<int:case_id>/report.ocsf.json", CaseReportOcsfView.as_view(), name="case-report-ocsf"),

    path("dashboard/summary/", DashboardSummaryView.as_view(), name="dashboard-summary"),
    path("dashboard/scopes/", DashboardScopesView.as_view(), name="dashboard-scopes"),

    path("campaigns/classification-counts/", CampaignClassificationCountsView.as_view(), name="campaign-classification-counts"),
    path("campaigns/pca/", CampaignPcaView.as_view(), name="campaign-pca"),
    path("campaigns/mail-volume/", CampaignMailVolumeView.as_view(), name="campaign-mail-volume"),
    path("campaigns/summary/", CampaignSummaryView.as_view(), name="campaign-summary"),
    path("campaigns/neighbours/", CampaignNeighboursView.as_view(), name="campaign-neighbours"),
    path("campaigns/<str:ref>/", CampaignDetailView.as_view(), name="campaign-detail"),

    path("profile/",                         ProfileView.as_view(),                     name="profile"),
    path("profile/appearance/",              AppearanceView.as_view(),                  name="profile-appearance"),
    path("profile/avatar/file/", AvatarFileView.as_view(), name="profile-avatar-file"),
    path("profile/avatar/upload/",           AvatarUploadView.as_view(),                name="profile-avatar-upload"),
    path("profile/preferences/",             PreferencesView.as_view(),                 name="profile-preferences"),
    path("profile/colors/",                  SemanticColorsView.as_view(),              name="profile-colors"),
    path("profile/colors/reset/",            ResetSemanticColorsView.as_view(),         name="profile-colors-reset"),
    path("profile/report-template/",         UserReportTemplateView.as_view(),          name="profile-report-template"),
    path("profile/report-template/preview/", UserReportTemplatePreviewView.as_view(),   name="profile-report-template-preview"),

    path("submissions/", SubmissionListView.as_view(), name="submissions-list"),
    path("submissions/<int:submission_id>/", SubmissionDetailsView.as_view(), name="submission-details"),
    path("submissions/<int:submission_id>/challenge/", SubmissionChallengeView.as_view(), name="submission-challenge"),
    path("submissions/<int:submission_id>/ticket/", SubmissionTicketView.as_view(), name="submission-ticket"),
    path("submissions/<int:submission_id>/verdict/", SubmissionVerdictView.as_view(), name="submission-verdict"),
    path("submissions/<int:submission_id>/about-domains/", SubmissionDomainContextView.as_view(), name="submission-about-domains"),
    path("lookup/", ObservableLookupView.as_view(), name="observable-lookup"),
    path("submissions/<int:submission_id>/urls/<int:url_id>/analyze/",
         SubmissionUrlAnalyzeView.as_view(), name="submission-url-analyze"),

    path("settings/consistency-review/", ConsistencyReviewListView.as_view(), name="settings-consistency-review"),
    path("settings/consistency-review/<int:case_id>/", ConsistencyReviewMarkView.as_view(), name="settings-consistency-review-mark"),
    path("settings/watch-rules/", WatchRuleListView.as_view(), name="settings-watch-rules"),
    path("settings/watch-rules/test/", WatchRuleTryView.as_view(), name="settings-watch-rule-test"),
    path("settings/watch-rules/<int:pk>/", WatchRuleDetailView.as_view(), name="settings-watch-rule"),
    path("blocklist/<str:kind>/", BlocklistView.as_view(), name="blocklist"),
    path("settings/list/<str:section>/", SettingsListView.as_view(), name="settings-list"),
    path("settings/list/<str:section>/history/", SettingsListHistoryView.as_view(), name="settings-list-history"),
    path("settings/list/<str:section>/<int:item_id>/", SettingsListItemDeleteView.as_view(), name="settings-list-delete"),
    path("settings/mailboxes/", MailboxListView.as_view(), name="settings-mailboxes"),
    path("settings/mailboxes/test/", MailboxTestView.as_view(), name="settings-mailbox-test"),
    path("settings/mailboxes/<int:pk>/", MailboxView.as_view(), name="settings-mailbox"),
    path("settings/feeder-options/", FeederOptionsView.as_view(), name="settings-feeder-options"),
    path("settings/sign-in/", SignInView.as_view(), name="sign-in"),
    path("settings/sign-in/test/<str:kind>/", SignInTestView.as_view(), name="sign-in-test"),
    path("settings/storage/", StorageView.as_view(), name="settings-storage"),
    path("settings/storage/test/", StorageTestView.as_view(), name="settings-storage-test"),
    path("settings/outgoing-mail/", OutgoingMailView.as_view(), name="settings-outgoing-mail"),
    path("settings/outgoing-mail/test/", OutgoingMailTestView.as_view(), name="settings-outgoing-mail-test"),
    path("settings/analysis/", AnalysisOptionListView.as_view(), name="settings-analysis"),
    path("settings/analysis/<str:key>/", AnalysisOptionView.as_view(), name="settings-analysis-option"),
    path("settings/branding/", BrandingListView.as_view(), name="settings-branding"),
    path("settings/branding/<str:slot>/", BrandingImageView.as_view(), name="settings-branding-image"),
    path("settings/email-feeder/", EmailFeederSettingsView.as_view(), name="settings-email-feeder"),
    path("feeder/health/", FeederHealthView.as_view(), name="feeder-health"),
    path("feeder/storage/", FeederStorageView.as_view(), name="feeder-storage"),
    path("feeder/submissions/<str:submission_id>/upload-links/", UploadLinksView.as_view(), name="feeder-upload-links"),
    path("feeder/submissions/<str:submission_id>/commit/", CommitView.as_view(), name="feeder-commit"),
    path("operations/analyzers/", OperationsAnalyzersView.as_view(), name="operations-analyzers"),
    path("health/", HealthView.as_view(), name="suspicious-health"),
    path("settings/analyzers/", AnalyzerSettingsListView.as_view(), name="settings-analyzers"),
    path("settings/analyzers/<int:analyzer_id>/", AnalyzerSettingsDetailView.as_view(), name="settings-analyzer-detail"),

    path("investigations/", InvestigationListView.as_view(), name="investigation-list"),
    path("investigations/<int:case_id>/", InvestigationDetailsView.as_view(), name="investigation-details"),
    path("investigations/<int:case_id>/exercise/", InvestigationExerciseView.as_view(), name="investigation-exercise"),
    path("investigations/bulk/verdict/", InvestigationBulkVerdictView.as_view(), name="investigation-bulk-verdict"),
    path("investigations/bulk/redo-analysis/", InvestigationBulkRedoView.as_view(), name="investigation-bulk-redo"),
    path("investigations/<int:case_id>/edit-global/", InvestigationGlobalEditView.as_view(), name="investigation-edit-global"),
    path("investigations/<int:case_id>/redo-analysis/",
         InvestigationRedoAnalysisView.as_view(), name="investigation-redo-analysis"),

    path("investigations/<int:case_id>/findings/", FindingsView.as_view(), name="investigation-findings"),
    path("investigations/<int:case_id>/findings/<int:finding_id>/", FindingReviewView.as_view(),
         name="investigation-finding"),
    path("investigations/<int:case_id>/ask/", CaseQuestionView.as_view(), name="investigation-ask"),
    path("investigations/<int:case_id>/workflow-run/", WorkflowRunView.as_view(), name="investigation-workflow-run"),

    path("yara-rules/", YaraRuleListView.as_view(), name="yara-rules"),
    path("yara-rules/try/", YaraRuleTryView.as_view(), name="yara-rule-try"),
    path("yara-rules/<int:pk>/", YaraRuleDetailView.as_view(), name="yara-rule"),

    path("workflows/", WorkflowListView.as_view(), name="workflows"),
    path("workflows/blocks/", WorkflowBlocksView.as_view(), name="workflow-blocks"),
    path("workflows/<int:pk>/", WorkflowDetailView.as_view(), name="workflow-detail"),
    path("workflows/<int:pk>/draft/", WorkflowDraftView.as_view(), name="workflow-draft"),
    path("workflows/<int:pk>/publish/", WorkflowPublishView.as_view(), name="workflow-publish"),
    path("workflows/<int:pk>/versions/<int:number>/", WorkflowVersionView.as_view(), name="workflow-version"),
    path("workflows/<int:pk>/use/", WorkflowUseView.as_view(), name="workflow-use"),
    path("workflows/<int:pk>/try/", WorkflowTryView.as_view(), name="workflow-try"),
    path("workflows/<int:pk>/try-pasted/", WorkflowTryPastedView.as_view(), name="workflow-try-pasted"),
    path("workflows/<int:pk>/replay/", WorkflowReplayView.as_view(), name="workflow-replay"),
    path("workflows/<int:pk>/replay/<str:job>/", WorkflowReplayStatusView.as_view(), name="workflow-replay-status"),

    path("submit/config/", SubmitConfigView.as_view(), name="submit-config"),
    path("submit/url/", SubmitUrlView.as_view(), name="submit-url"),
    path("submit/other/", SubmitOtherView.as_view(), name="submit-other"),
    path("submit/file/", SubmitFileView.as_view(), name="submit-file"),
    path("submit/indicators/", SubmitIndicatorsView.as_view(), name="submit-indicators"),
    path("submit/indicators/extract/", SubmitIocFileExtractView.as_view(), name="submit-indicators-extract"),

    path("home/summary/", HomeSummaryView.as_view(), name="home-summary"),

    path("cortex/webhook/", CortexWebhookView.as_view(), name="cortex-webhook"),

    path("config/<str:scope>/", ServiceConfigView.as_view(), name="service-config"),

    path("connectors/", ConnectorListView.as_view(), name="connectors-list"),
    path("connectors/enabled/", EnabledConnectorsView.as_view(), name="connectors-enabled"),
    path("connectors/<str:name>/webhook/", ConnectorWebhookView.as_view(), name="connector-webhook"),
    path("connectors/<str:name>/", ConnectorStateView.as_view(), name="connector-state"),
    path("connectors/<str:name>/config/", ConnectorConfigView.as_view(), name="connector-config"),
    path("connectors/<str:name>/test/", ConnectorTestView.as_view(), name="connector-test"),
    path("connectors/<str:name>/deliveries/", ConnectorDeliveriesView.as_view(), name="connector-deliveries"),
    path("ai-model/status/", ai.StatusView.as_view(), name="ai-model-status"),
    path("ai-model/versions/", ai.VersionsView.as_view(), name="ai-model-versions"),
    path("ai-model/candidates/", ai.CandidatesView.as_view(), name="ai-model-candidates"),
    path("ai-model/shadow/", ai.ShadowView.as_view(), name="ai-model-shadow"),
    path("ai-model/shadow/start/", ai.ShadowStartView.as_view(), name="ai-model-shadow-start"),
    path("ai-model/promote/", ai.PromoteView.as_view(), name="ai-model-promote"),
    path("ai-model/rollback/", ai.RollbackView.as_view(), name="ai-model-rollback"),
    path("ai-model/discard/", ai.DiscardView.as_view(), name="ai-model-discard"),
    path("ai-model/extend/", ai.ExtendView.as_view(), name="ai-model-extend"),
    path("ai-model/reviews/", ai.ReviewsView.as_view(), name="ai-model-reviews"),
    path("ai-model/reviews/all/", ai.ReviewAllView.as_view(), name="ai-model-reviews-all"),
    path("ai-model/recheck/", ai.RecheckView.as_view(), name="ai-model-recheck"),
    path("ai-model/retrain/", ai.RetrainView.as_view(), name="ai-model-retrain"),
    path("ai-model/jobs/", ai.JobsView.as_view(), name="ai-model-jobs"),
    path("ai-model/ledger/", ai.LedgerView.as_view(), name="ai-model-ledger"),
    path("ai-model/flags/", ai.FlagsView.as_view(), name="ai-model-flags"),
    path("ai-model/flags/<int:pk>/resolve/", ai.ResolveFlagView.as_view(), name="ai-model-flag-resolve"),
    path("ai-model/queue/", ai.QueueView.as_view(), name="ai-model-queue"),
    path("ai-model/breaker/reset/", ai.BreakerResetView.as_view(), name="ai-model-breaker-reset"),
]
