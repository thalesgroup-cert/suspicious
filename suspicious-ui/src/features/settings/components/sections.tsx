import * as React from "react";
import {
  BlockOutlined,
  CampaignOutlined,
  CheckCircleOutlined,
  ExtensionOutlined,
  GroupsOutlined,
  HubOutlined,
  ImageOutlined,
  InsertDriveFileOutlined,
  LockOutlined, SendOutlined, MailOutlined,
  PsychologyOutlined,
  FactCheckOutlined,
  RouterOutlined,
  StorageOutlined,
  TuneOutlined,
  VisibilityOutlined,
} from "@mui/icons-material";

import type { EditableListSection, SettingsSection } from "@/features/settings/api";
import { isIpAddress } from "@/features/submit/parseIndicators";
import { AiModelPanel } from "@/features/aiModel/components/AiModelPanel";
import { ConnectorsPanel } from "@/features/settings/components/ConnectorsPanel";
import { AnalysisOptionsPanel } from "@/features/settings/components/AnalysisOptionsPanel";
import { BrandingPanel } from "@/features/settings/components/BrandingPanel";
import { CisoUsersPanel } from "@/features/settings/components/CisoUsersPanel";
import { DomainPairPanel } from "@/features/settings/components/ReadOnlyListPanel";
import { EditableListPanel } from "@/features/settings/components/EditableListPanel";
import { SignInPanel } from "@/features/settings/components/SignInPanel";
import { OutgoingMailPanel } from "@/features/settings/components/OutgoingMailPanel";
import { FeederPanel } from "@/features/settings/components/FeederPanel";
import { StoragePanel } from "@/features/settings/components/StoragePanel";
import { ScoringTable } from "@/features/settings/components/ScoringTable";
import { WatchRulesPanel } from "@/features/settings/components/WatchRulesPanel";
import { ConsistencyReviewPanel } from "@/features/settings/components/ConsistencyReviewPanel";
import type { Permission } from "@/api/permissions";

export type SectionKind = "list" | "toggle" | "scoring" | "ciso_users" | "domain_pair" | "connectors" | "ai_model" | "watch_rules" | "consistency_review" | "analysis_options" | "branding" | "outgoing_mail" | "sign_in" | "storage";

/** Sidebar keys: backend settings sections plus UI-only panels. */
export type SectionKey = SettingsSection | "connectors" | "ai_model" | "watch_rules" | "consistency_review" | "analysis_options" | "branding" | "outgoing_mail" | "sign_in" | "storage";

type SectionGroupKey = "lists" | "access" | "ingestion" | "scoring" | "integrations";

type SectionMeta = {
  key: SectionKey;
  group: SectionGroupKey;
  title: string;
  subtitle: string;
  icon: React.ReactNode;
  kind: SectionKind;
  badge?: number;
  /** Listed only for users who hold this permission. */
  requiresPermission?: Permission;
  /** Listed only while this connector is enabled. */
  requiresConnector?: string;
};

/** Ruling G1 and G2: the AI model card needs manage_ai_model (Admin) and follows the connector's toggle. */
export function isSectionVisible(s: SectionMeta, permissions: readonly string[], enabledConnectors: readonly string[]) {
  return (!s.requiresPermission || permissions.includes(s.requiresPermission)) &&
    (!s.requiresConnector || enabledConnectors.includes(s.requiresConnector));
}

/**
 * One sentence per list on what it does, taken from the backend: allow_list.py and case_handler.py
 * (allowlists skip analysis), artifacts.py (denylist marks a domain dangerous). Campaign domains are authorized
 * phishing simulations: they are also unioned into the deny-listed set (case_score_calculation.py), so they are still
 * scored Dangerous, and they are never shared to MISP.
 */
const LIST_PURPOSE: Partial<Record<SectionKey, string>> = {
  domains_allow: "URLs on these domains are treated as safe and skip analysis. A deny, Watcher or campaign domain wins over an allow entry.",
  domains_deny: "A domain on this list is marked dangerous when it appears in a submitted email.",
  emails_files_allow: "Files with these hashes are treated as safe and skip analysis.",
  filetypes_allow: "Every file of a listed type is treated as safe and skips analysis, whatever it contains.",
  ips_allow: "IP addresses on this list are treated as safe and skip analysis.",
  campaign_domains_allow: "Authorized phishing simulations: still scored Dangerous, never shared to MISP.",
};

export function SectionContent({ section }: { section: SectionMeta }) {
  switch (section.kind) {
    case "domain_pair":
      return (
        <DomainPairPanel
          editableSection={section.key as "domains_allow" | "domains_deny"}
          title={section.title}
          purpose={LIST_PURPOSE[section.key]}
        />
      );
    case "list": {
      const ips = section.key === "ips_allow";
      return (
        <EditableListPanel
          section={section.key as EditableListSection}
          title={section.title}
          placeholder={ips ? "Paste IP addresses, one per line or comma-separated…" : "Paste values, one per line or comma-separated…"}
          purpose={LIST_PURPOSE[section.key]}
          // The backend refuses the whole batch for one bad address; say which one before sending.
          validate={ips ? isIpAddress : undefined}
          valueLabel={ips ? "IP address" : undefined}
        />
      );
    }
    case "toggle":
      return <FeederPanel />;
    case "scoring":
      return <ScoringTable />;
    case "branding":
      return <BrandingPanel />;
    case "outgoing_mail":
      return <OutgoingMailPanel />;
    case "sign_in":
      return <SignInPanel />;
    case "storage":
      return <StoragePanel />;
    case "analysis_options":
      return <AnalysisOptionsPanel />;
    case "ciso_users":
      return <CisoUsersPanel />;
    case "connectors":
      return <ConnectorsPanel />;
    case "ai_model":
      return <AiModelPanel />;
    case "watch_rules":
      return <WatchRulesPanel />;
    case "consistency_review":
      return <ConsistencyReviewPanel />;
    default:
      return null;
  }
}

export const SECTIONS: SectionMeta[] = [
  {
    key: "domains_allow",
    group: "lists",
    title: "Domains allowlist",
    subtitle: "Manage local allowlist and Watcher legit domains.",
    icon: <CheckCircleOutlined />,
    kind: "domain_pair",
  },
  {
    key: "domains_deny",
    group: "lists",
    title: "Domains denylist",
    subtitle: "Manage local denylist and Watcher monitored domains.",
    icon: <BlockOutlined />,
    kind: "domain_pair",
  },
  {
    key: "campaign_domains_allow",
    group: "lists",
    title: "Campaign domains",
    subtitle: "Domains of authorized phishing simulations.",
    icon: <CampaignOutlined />,
    kind: "list",
  },
  {
    key: "ips_allow",
    group: "lists",
    title: "IP allowlist",
    subtitle: "Allow known safe IP addresses.",
    icon: <RouterOutlined />,
    kind: "list",
  },
  {
    key: "emails_files_allow",
    group: "lists",
    title: "Files allowlist",
    subtitle: "Allow known safe file hashes.",
    icon: <InsertDriveFileOutlined />,
    kind: "list",
  },
  {
    key: "filetypes_allow",
    group: "lists",
    title: "Filetypes allowlist",
    subtitle: "Allow known safe file extensions.",
    icon: <ExtensionOutlined />,
    kind: "list",
  },
  {
    key: "watch_rules",
    group: "lists",
    title: "Watch rules",
    subtitle: "Be told when a submission contains a pattern.",
    icon: <VisibilityOutlined />,
    kind: "watch_rules",
  },
  {
    key: "ciso_users",
    group: "access",
    title: "CISO users",
    subtitle: "Review scoped CISO identities.",
    icon: <GroupsOutlined />,
    kind: "ciso_users",
  },
  {
    key: "email_feeder",
    group: "ingestion",
    title: "Email feeder",
    subtitle: "Collect reported mail from mailboxes.",
    icon: <MailOutlined />,
    kind: "toggle",
  },
  {
    key: "outgoing_mail",
    group: "ingestion",
    title: "Outgoing mail",
    subtitle: "The mail server, texts and links of the mails Suspicious sends.",
    icon: <SendOutlined />,
    kind: "outgoing_mail",
    requiresPermission: "manage_feeder",
  },
  {
    key: "sign_in",
    group: "ingestion",
    title: "Sign-in",
    subtitle: "LDAP directory and single sign-on.",
    icon: <LockOutlined />,
    kind: "sign_in",
    requiresPermission: "manage_sign_in",
  },
  {
    key: "scoring",
    group: "scoring",
    title: "Analyzer scoring",
    subtitle: "Tune analyzer weights.",
    icon: <TuneOutlined />,
    kind: "scoring",
  },
  {
    key: "analysis_options",
    group: "scoring",
    title: "Analysis options",
    subtitle: "URL analysis, re-checks and detection, with defaults.",
    icon: <TuneOutlined />,
    kind: "analysis_options",
  },
  {
    key: "connectors",
    group: "integrations",
    title: "Connectors",
    subtitle: "Enable integrations and tune their config.",
    icon: <HubOutlined />,
    kind: "connectors",
  },
  {
    key: "branding",
    group: "integrations",
    title: "Branding",
    subtitle: "Images in the mails Suspicious sends.",
    icon: <ImageOutlined />,
    kind: "branding",
  },
  {
    key: "storage",
    group: "integrations",
    title: "Storage",
    subtitle: "The object storage in use, and a test of its buckets.",
    icon: <StorageOutlined />,
    kind: "storage",
    requiresPermission: "manage_feeder",
  },
  {
    key: "consistency_review",
    group: "integrations",
    title: "Mail consistency review",
    subtitle: "Mark what the sender checks recorded as a false alarm or confirmed.",
    icon: <FactCheckOutlined />,
    kind: "consistency_review",
  },
  {
    key: "ai_model",
    group: "integrations",
    title: "AI model",
    subtitle: "Retrain, shadow, promote and roll back the mail classifier.",
    icon: <PsychologyOutlined />,
    kind: "ai_model",
    requiresPermission: "manage_ai_model",
    requiresConnector: "ai_model",
  },
];

const GROUP_LABELS: [SectionGroupKey, string][] = [
  ["lists", "Detection lists"],
  ["access", "Access"],
  ["ingestion", "Ingestion"],
  ["scoring", "Scoring"],
  ["integrations", "Integrations"],
];

export const GROUPS: { key: SectionGroupKey; label: string; sections: SectionMeta[] }[] =
  GROUP_LABELS.map(([key, label]) => ({
    key,
    label,
    sections: SECTIONS.filter((s) => s.group === key),
  }));

/** URL param to section key; null when unknown so the caller can redirect. */
export function parseSection(raw: string | undefined): SectionKey | null {
  const key = raw?.replace(/\/+$/, "");
  return SECTIONS.find((s) => s.key === key)?.key ?? null;
}
