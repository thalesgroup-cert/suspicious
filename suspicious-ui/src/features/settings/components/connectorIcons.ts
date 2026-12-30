import AttachFileOutlined from "@mui/icons-material/AttachFileOutlined";
import AutoAwesomeOutlined from "@mui/icons-material/AutoAwesomeOutlined";
import DescriptionOutlined from "@mui/icons-material/DescriptionOutlined";
import EmailOutlined from "@mui/icons-material/EmailOutlined";
import ExtensionOutlined from "@mui/icons-material/ExtensionOutlined";
import HealthAndSafetyOutlined from "@mui/icons-material/HealthAndSafetyOutlined";
import HubOutlined from "@mui/icons-material/HubOutlined";
import IntegrationInstructionsOutlined from "@mui/icons-material/IntegrationInstructionsOutlined";
import LanguageOutlined from "@mui/icons-material/LanguageOutlined";
import LinkOutlined from "@mui/icons-material/LinkOutlined";
import ManageSearchOutlined from "@mui/icons-material/ManageSearchOutlined";
import PsychologyOutlined from "@mui/icons-material/PsychologyOutlined";
import QuestionAnswerOutlined from "@mui/icons-material/QuestionAnswerOutlined";
import RuleOutlined from "@mui/icons-material/RuleOutlined";
import SchemaOutlined from "@mui/icons-material/SchemaOutlined";
import SensorsOutlined from "@mui/icons-material/SensorsOutlined";
import ShareOutlined from "@mui/icons-material/ShareOutlined";
import VisibilityOutlined from "@mui/icons-material/VisibilityOutlined";
import type { SvgIconProps } from "@mui/material";
import type { ComponentType } from "react";

type ConnectorIconType = ComponentType<SvgIconProps>;

export const CONNECTOR_ICONS: Record<string, ConnectorIconType> = {
  thehive: HubOutlined,
  misp: ShareOutlined,
  watcher: VisibilityOutlined,
  smtp_notify: EmailOutlined,
  ai_model: PsychologyOutlined,
  ai_narration: AutoAwesomeOutlined,
  case_assistant: QuestionAnswerOutlined,
  attachment_checks: AttachFileOutlined,
  mail_signals: SensorsOutlined,
  mail_consistency: RuleOutlined,
  url_evidence: LinkOutlined,
  domain_intel: LanguageOutlined,
  pattern_watch: ManageSearchOutlined,
  hypercare: HealthAndSafetyOutlined,
  markdown_report: DescriptionOutlined,
  ocsf: SchemaOutlined,
  xsoar: IntegrationInstructionsOutlined,
};

export const DEFAULT_CONNECTOR_ICON: ConnectorIconType = ExtensionOutlined;
