import { describe, it, expect } from "vitest";
import { filterItems, getPageTitle, type NavItemConfig } from "@/layouts/nav";

const item = (to: string, label: string, elevatedOnly?: boolean): NavItemConfig =>
  ({ to, label, elevatedOnly, icon: null as unknown as NavItemConfig["icon"] });

const items = [
  item("/", "Home"),
  item("/submit", "Submit"),
  item("/investigation", "Investigation", true),
];

describe("filterItems", () => {
  it("hides elevated-only items for non-elevated users", () => {
    expect(filterItems(items, false).map((i) => i.label)).toEqual(["Home", "Submit"]);
  });

  it("shows everything for elevated users", () => {
    expect(filterItems(items, true)).toHaveLength(3);
  });
});

describe("filterItems with a permission", () => {
  it("shows an item that needs a permission only to someone who holds it", () => {
    const gated = { ...item("/workflows", "Workflows"), requiresPermission: "manage_workflows" as const };
    expect(filterItems([gated], true, () => false)).toHaveLength(0);
    expect(filterItems([gated], false, (p) => p === "manage_workflows")).toHaveLength(1);
    expect(filterItems([gated], true)).toHaveLength(0); // no answer given: hidden
  });
});

describe("getPageTitle", () => {
  it("matches a non-root route by prefix", () => {
    expect(getPageTitle("/submit/new", items)).toBe("Submit");
    expect(getPageTitle("/investigation", items)).toBe("Investigation");
  });

  it("does not prefix-match the root route", () => {
    expect(getPageTitle("/unknown", items)).toBe("Workspace");
  });

  it("matches the root route exactly", () => {
    expect(getPageTitle("/", items)).toBe("Home");
  });
});

import { ACCOUNT_NAV } from "@/layouts/navConfig";

describe("account nav", () => {
  it("shows Settings only to someone who may manage settings (a CISO may not)", () => {
    const labels = (can: boolean) => filterItems(ACCOUNT_NAV, true, (p) => can && p === "manage_settings").map((i) => i.label);
    expect(labels(false)).not.toContain("Settings");
    expect(labels(true)).toContain("Settings");
  });
});
