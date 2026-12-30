/** Test-only: the permissions the backend gives each role group (profiles/roles.py), so a mock user can be built from groups. */
const ROLE_PERMISSIONS: Record<string, string[]> = {
  Admin: ["investigate", "edit_case", "manage_settings", "view_stats", "dashboard_all_scopes", "view_all_submissions",
    "view_ai_model", "manage_ai_model", "read_blocklist", "grant_all_scope", "manage_workflows"],
  CERT: ["investigate", "edit_case", "manage_settings", "view_stats", "dashboard_all_scopes", "view_all_submissions", "read_blocklist", "manage_workflows"],
  CISO: ["investigate", "view_stats", "view_scoped_submissions", "view_ai_model"],
  BlocklistReader: ["read_blocklist"],
};

export function permissionsFor(groups: string[]): string[] {
  return [...new Set(groups.flatMap((g) => ROLE_PERMISSIONS[g] ?? []))].sort();
}
