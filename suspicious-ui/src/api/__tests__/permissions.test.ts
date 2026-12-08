import { describe, expect, it } from "vitest";
import { can } from "@/api/permissions";

describe("can", () => {
  it("is true only for a permission the user holds", () => {
    const me = { permissions: ["investigate", "edit_case"] };
    expect(can(me, "investigate")).toBe(true);
    expect(can(me, "edit_case")).toBe(true);
    expect(can(me, "manage_settings")).toBe(false);
  });

  it("is false without a user or without the list (an old backend)", () => {
    expect(can(undefined, "investigate")).toBe(false);
    expect(can(null, "investigate")).toBe(false);
    expect(can({}, "investigate")).toBe(false);
    expect(can({ permissions: [] }, "investigate")).toBe(false);
  });

  it("does not read the group names", () => {
    expect(can({ permissions: [], groups: ["Admin", "CERT", "CISO"] } as never, "manage_settings")).toBe(false);
  });
});
