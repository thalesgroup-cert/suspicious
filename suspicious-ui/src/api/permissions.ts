/**
 * What the user may do, as the backend says it (`permissions` on /auth/me, from the role groups the user is in).
 * Ask for a permission, not a group name: the groups stay for identity and display only (persona, role badge).
 */
export type Permission =
  | "investigate"
  | "edit_case"
  | "manage_settings"
  | "view_stats"
  | "dashboard_all_scopes"
  | "view_all_submissions"
  | "view_scoped_submissions"
  | "view_ai_model"
  | "manage_ai_model"
  | "read_blocklist"
  | "manage_workflows"
  | "manage_feeder"
  | "manage_sign_in"
  | "grant_all_scope";

export function can(me: { permissions?: string[] } | null | undefined, permission: Permission): boolean {
  return !!me?.permissions?.includes(permission);
}
