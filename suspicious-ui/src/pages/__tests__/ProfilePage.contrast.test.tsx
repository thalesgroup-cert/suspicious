import { describe, expect, it, vi } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";
import { fixtureMe, fixtureProfile } from "@/test/fixtures";
import { themes, type ThemeName } from "@/styles/themes";
import { contrastRatio, flatten } from "@/shared/lib/contrast";

vi.mock("@/api/auth", () => ({ getMe: vi.fn(), hydrateColorsAfterSso: vi.fn(), hydrateAppearanceFromMe: vi.fn() }));
vi.mock("@/features/profile/api", () => ({
  getProfile: vi.fn(), updateAppearance: vi.fn(), updatePreferences: vi.fn(),
  updateSemanticColors: vi.fn(), resetSemanticColors: vi.fn(), uploadAvatar: vi.fn(),
}));
vi.mock("@/features/home/api", () => ({ getHomeSummary: vi.fn().mockResolvedValue({ suggested_scopes: {} }), setCisoScope: vi.fn() }));

import { getMe } from "@/api/auth";
import { getProfile } from "@/features/profile/api";
import ProfilePage from "../ProfilePage";

/** Text contrast of a chip against its own fill over the theme's cards. */
function chipContrast(label: string, name: ThemeName) {
  const chip = screen.getByText(label).closest(".MuiChip-root")!;
  const style = getComputedStyle(chip);
  const fill = flatten(style.backgroundColor, themes[name].palette.background.paper);
  return contrastRatio(flatten(style.color, fill), fill);
}

describe("Appearance labels", () => {
  it("are readable in every theme", async () => {
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
    const wrong: string[] = [];
    for (const name of Object.keys(themes) as ThemeName[]) {
      localStorage.clear();
      localStorage.setItem("suspicious.theme", name);
      vi.mocked(getProfile).mockResolvedValue({ ...fixtureProfile, theme: name, auto_seasonal: false });
      const { unmount } = renderWithProviders(<ProfilePage />, { initialPath: "/profile" });
      await userEvent.click(await screen.findByText("Theme and UI style", {}, { timeout: 5000 }));
      await screen.findByText("saved", {}, { timeout: 5000 });
      for (const label of ["saved", "Off"]) {
        const ratio = chipContrast(label, name);
        if (ratio < 4.5) wrong.push(`${name} ${label} ${ratio.toFixed(1)}`);
      }
      unmount();
    }
    localStorage.clear();
    expect(wrong).toEqual([]);
  }, 60_000);
});
