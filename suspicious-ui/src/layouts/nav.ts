import type { ReactElement } from "react";

import type { Permission } from "@/api/permissions";

export const DRAWER_WIDE = 256;
export const DRAWER_SLIM = 72;

export type NavItemConfig = {
  to: string;
  label: string;
  icon: ReactElement;
  elevatedOnly?: boolean;
  /** Shown only to someone who holds this permission. */
  requiresPermission?: Permission;
};

export function filterItems(items: NavItemConfig[], isElevated: boolean, has?: (p: Permission) => boolean) {
  return items.filter(
    (i) => (!i.elevatedOnly || isElevated) && (!i.requiresPermission || !!has?.(i.requiresPermission)),
  );
}

export function getPageTitle(pathname: string, items: NavItemConfig[]) {
  return (
    items.find((i) => i.to !== "/" && pathname.startsWith(i.to))?.label ??
    items.find((i) => i.to === pathname)?.label ??
    "Workspace"
  );
}
