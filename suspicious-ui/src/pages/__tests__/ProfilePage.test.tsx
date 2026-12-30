import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient } from "@tanstack/react-query";
import { renderWithProviders } from "@/test/utils";
import { fixtureMe, fixtureProfile } from "@/test/fixtures";

vi.mock("@/api/auth", () => ({
  getMe: vi.fn(),
  hydrateColorsAfterSso: vi.fn(),
  hydrateAppearanceFromMe: vi.fn(),
}));

vi.mock("@/features/profile/api", () => ({
  getProfile: vi.fn(),
  updateAppearance: vi.fn(),
  updatePreferences: vi.fn(),
  updateSemanticColors: vi.fn(),
  resetSemanticColors: vi.fn(),
  uploadAvatar: vi.fn(),
}));

vi.mock("@/features/home/api", () => ({
  getHomeSummary: vi.fn().mockResolvedValue({ suggested_scopes: { country: "RO", region: "EMEA" } }),
  setCisoScope: vi.fn().mockResolvedValue({ scope: "RO" }),
}));


import { getMe } from "@/api/auth";
import { getProfile, updateAppearance, updatePreferences, uploadAvatar } from "@/features/profile/api";
import { getStyleCategories } from "@/features/profile/avatar";
import ProfilePage from "../ProfilePage";
import { permissionsFor } from "@/test/permissions";

describe("ProfilePage - Test Suite", () => {
  beforeEach(() => {
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
    vi.mocked(getProfile).mockResolvedValue(fixtureProfile);
    vi.mocked(updatePreferences).mockResolvedValue(fixtureProfile);
  });

  describe("Page Navigation and Access", () => {
    it("renders without crashing on the profile route", async () => {
      const { container } = renderWithProviders(<ProfilePage />, {
        initialPath: "/profile",
      });
      await waitFor(() => expect(container.firstChild).toBeTruthy());
    });

    it("calls getProfile and getMe on mount", async () => {
      renderWithProviders(<ProfilePage />, { initialPath: "/profile" });
      await waitFor(() => {
        expect(getMe).toHaveBeenCalled();
        expect(getProfile).toHaveBeenCalled();
      });
    });
  });

  describe("Display", () => {
    it("shows the Appearance section", async () => {
      renderWithProviders(<ProfilePage />, { initialPath: "/profile" });
      expect(
        await screen.findByText(/appearance/i, {}, { timeout: 5000 })
      ).toBeInTheDocument();
    });

    it("shows the Acknowledgements preference row", async () => {
      renderWithProviders(<ProfilePage />, { initialPath: "/profile" });
      expect(
        await screen.findByText(/acknowledgements/i, {}, { timeout: 5000 })
      ).toBeInTheDocument();
    });

  });

  it("counts an admin as elevated", async () => {
    vi.mocked(getMe).mockResolvedValue({ ...fixtureMe, groups: ["Admin"], permissions: permissionsFor(["Admin"]) });
    renderWithProviders(<ProfilePage />, { initialPath: "/profile" });
    expect(await screen.findByText("Elevated", {}, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.queryByText("Standard")).not.toBeInTheDocument();
  });

  describe("a failed save", () => {
    it("leaves preferences marked unsaved and keeps the choice", async () => {
      localStorage.clear();
      vi.mocked(updatePreferences).mockRejectedValue(new Error("down"));
      renderWithProviders(<ProfilePage />, { initialPath: "/profile" });
      await waitFor(() => expect(screen.getAllByRole("switch")[0]).toBeChecked(), { timeout: 5000 });
      await userEvent.click(screen.getAllByRole("switch")[0]);
      await userEvent.click(screen.getAllByRole("button", { name: /^save/i })[0]);

      expect(await screen.findByText(/preferences api failed/i)).toBeInTheDocument();
      expect(screen.getAllByRole("switch")[0]).not.toBeChecked();
      expect(screen.getByText("Unsaved preference changes")).toBeInTheDocument();
    });

    it("keeps an unsaved theme preview when preferences are saved", async () => {
      localStorage.clear();
      vi.mocked(updatePreferences).mockResolvedValue({ ...fixtureProfile, wants_results: false });
      renderWithProviders(<ProfilePage />, { initialPath: "/profile" });
      await userEvent.click(await screen.findByText("Theme and UI style", {}, { timeout: 5000 }));
      await userEvent.click(screen.getByRole("switch"));
      await userEvent.click(screen.getByText("Notifications and feedback"));
      await userEvent.click(screen.getAllByRole("switch")[1]);
      await userEvent.click(screen.getAllByRole("button", { name: /^save/i })[0]);
      await screen.findByText("Preferences saved.");

      await userEvent.click(screen.getByText("Theme and UI style"));
      expect(screen.getByRole("switch")).toBeChecked();
      expect(screen.getByText("unsaved")).toBeInTheDocument();
    });
  });

  describe("saved theme label", () => {
    beforeEach(() => localStorage.clear());
    const openAppearance = async () =>
      userEvent.click(await screen.findByText("Theme and UI style", {}, { timeout: 5000 }));

    it("shows the server's theme when the profile is already cached", async () => {
      vi.mocked(getProfile).mockResolvedValue({ ...fixtureProfile, theme: "paper" });
      // A return visit: the profile is already cached, which is when the preview took over.
      const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
      queryClient.setQueryData(["profile"], { ...fixtureProfile, theme: "paper" });
      renderWithProviders(<ProfilePage />, { initialPath: "/profile", queryClient });
      await openAppearance();

      expect(await screen.findByText("paper", {}, { timeout: 5000 })).toBeInTheDocument();
      expect(screen.getByText("saved")).toBeInTheDocument();
    });

    it("stays 'unsaved' when saving the appearance fails", async () => {
      vi.mocked(updateAppearance).mockRejectedValue(new Error("down"));
      renderWithProviders(<ProfilePage />, { initialPath: "/profile" });
      await openAppearance();

      await screen.findByText("saved", {}, { timeout: 5000 });
      await userEvent.click(screen.getByRole("switch"));
      await userEvent.click(screen.getAllByRole("button", { name: /^save/i })[0]);
      await waitFor(() => expect(updateAppearance).toHaveBeenCalled());

      expect(await screen.findByText(/appearance api failed/i)).toBeInTheDocument();
      expect(screen.getByText("unsaved")).toBeInTheDocument();
      expect(screen.queryByText("saved")).not.toBeInTheDocument();
    });
  });

  describe("CISO scope", () => {
    beforeEach(() => {
      vi.mocked(getMe).mockResolvedValue({
        ...fixtureMe,
        groups: ["CISO"], permissions: permissionsFor(["CISO"]),
        ciso_scope: "EMEA",
      });
    });

    it("shows a Management scope tab for a CISO", async () => {
      renderWithProviders(<ProfilePage />, { initialPath: "/profile" });
      expect(
        await screen.findByText(/management scope/i, {}, { timeout: 5000 })
      ).toBeInTheDocument();
    });

    it("opens the scope tab from the profile chip", async () => {
      renderWithProviders(<ProfilePage />, { initialPath: "/profile" });

      const chip = await screen.findByText(/scope: emea/i, {}, { timeout: 5000 });
      await userEvent.click(chip);

      expect(
        await screen.findByRole("button", { name: /save scope/i })
      ).toBeInTheDocument();
    });

    it("hides 'All cases' from a non-Admin CISO", async () => {
      renderWithProviders(<ProfilePage />, { initialPath: "/profile" });
      const chip = await screen.findByText(/scope: emea/i, {}, { timeout: 5000 });
      await userEvent.click(chip);
      await screen.findByRole("button", { name: /save scope/i });
      expect(screen.queryByLabelText(/all cases/i)).not.toBeInTheDocument();
    });

    it("shows 'All cases' to an Admin-group CISO", async () => {
      vi.mocked(getMe).mockResolvedValue({
        ...fixtureMe,
        groups: ["CISO", "Admin"], permissions: permissionsFor(["CISO", "Admin"]),
        ciso_scope: "EMEA",
      });
      renderWithProviders(<ProfilePage />, { initialPath: "/profile" });
      const chip = await screen.findByText(/scope: emea/i, {}, { timeout: 5000 });
      await userEvent.click(chip);
      expect(await screen.findByLabelText(/all cases/i)).toBeInTheDocument();
    });
  });

  describe("State across navigation", () => {
    it("keeps preference toggles checked after unmount/remount with warm query cache", async () => {
      localStorage.clear();
      const queryClient = new QueryClient({
        defaultOptions: {
          queries: { retry: false, gcTime: 5 * 60_000, staleTime: 0 },
          mutations: { retry: false },
        },
      });

      const { rerender } = renderWithProviders(<ProfilePage key="first" />, {
        initialPath: "/profile",
        queryClient,
      });

      await waitFor(() => {
        const toggles = screen.getAllByRole("switch");
        expect(toggles).toHaveLength(2);
        toggles.forEach((t) => expect(t).toBeChecked());
      });

      rerender(<ProfilePage key="second" />);

      await waitFor(() => {
        const toggles = screen.getAllByRole("switch");
        expect(toggles).toHaveLength(2);
        toggles.forEach((t) => expect(t).toBeChecked());
      });
    });
  });

  describe("Management", () => {
    it("keeps the profile mounted across renders without throwing", async () => {
      const { container } = renderWithProviders(<ProfilePage />, {
        initialPath: "/profile",
      });
      await waitFor(() => expect(getProfile).toHaveBeenCalled());
      await waitFor(() => expect(container.textContent ?? "").not.toBe(""));
    });
  });

  describe("Avatar section", () => {
    it("keeps an unsaved style when another section is saved", async () => {
      const user = userEvent.setup();
      // An uploaded photo's URL is signed anew on every fetch.
      const uploaded = (url: string) => ({
        ...fixtureProfile,
        avatar: { style: "upload", seed: "avatars/1/x.jpg", url },
      });
      vi.mocked(getProfile).mockResolvedValue(uploaded("https://signed/1"));
      vi.mocked(updatePreferences).mockResolvedValue(uploaded("https://signed/2"));
      renderWithProviders(<ProfilePage />, { initialPath: "/profile" });

      await user.click(await screen.findByText("Avatar"));
      await user.click(await screen.findByAltText("Bottts"));
      await screen.findByText("Unsaved avatar changes");

      await user.click(screen.getByText("Preferences"));
      await user.click(screen.getAllByRole("switch")[0]);
      await user.click(screen.getAllByRole("button", { name: /^save/i })[0]);
      await screen.findByText("Preferences saved.");

      await user.click(screen.getByText("Avatar"));
      expect(await screen.findByText("Unsaved avatar changes")).toBeInTheDocument();
    });

    it("clears pinned options when switching to a different style", async () => {
      const user = userEvent.setup();
      renderWithProviders(<ProfilePage />, { initialPath: "/profile" });

      await user.click(await screen.findByText("Avatar"));
      await user.click(await screen.findByAltText("Avataaars"));

      const eyes = getStyleCategories("avataaars").find((c) => c.key === "eyes")!;
      await user.click(await screen.findByLabelText("Eyes options"));
      await user.click(await screen.findByLabelText(`Eyes ${eyes.values[0]}`));
      await waitFor(() => {
        expect(screen.getByLabelText("Eyes options")).toHaveTextContent(eyes.values[0]);
      });

      await user.click(await screen.findByAltText("Bottts"));
      await user.click(await screen.findByAltText("Avataaars"));

      await waitFor(() => {
        expect(screen.getByLabelText("Eyes options")).toHaveTextContent("Auto");
      });
    });

    it("shows the uploaded photo and clears the dirty state after a successful upload", async () => {
      const user = userEvent.setup();
      // An image that loads: MUI's Avatar removes the <img> once its address fails.
      const url = "data:image/gif;base64,R0lGODlhAQABAAAAACH5BAEKAAEALAAAAAABAAEAAAICTAEAOw==";
      vi.mocked(uploadAvatar).mockResolvedValue({
        ...fixtureProfile,
        avatar: { style: "upload", seed: "avatars/1/x.jpg", url },
      });

      renderWithProviders(<ProfilePage />, { initialPath: "/profile" });
      await user.click(await screen.findByText("Avatar"));

      const file = new File(["bytes"], "photo.jpg", { type: "image/jpeg" });
      const input = screen.getByLabelText(/upload photo/i) as HTMLInputElement;
      await user.upload(input, file);

      await waitFor(() => {
        expect(uploadAvatar).toHaveBeenCalledWith(file);
      });
      await waitFor(() => {
        const img = screen.getAllByRole("img").find((el) => el.getAttribute("src") === url);
        expect(img).toBeTruthy();
      }, { timeout: 5000 });
      await waitFor(() => {
        expect(screen.queryByText("Unsaved avatar changes")).not.toBeInTheDocument();
      });
    });

    it("locks the seed to the real initials when switching to the Initials style", async () => {
      const user = userEvent.setup();
      renderWithProviders(<ProfilePage />, { initialPath: "/profile" });

      await user.click(await screen.findByText("Avatar"));
      await user.click(await screen.findByAltText("Initials"));

      await waitFor(() => {
        expect(screen.getByText(/always your initials/i)).toBeInTheDocument();
      });
    });
  });
});
