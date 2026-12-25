import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";

vi.mock("@/features/settings/api", () => ({
  fetchBrandingImages: vi.fn(),
  uploadBrandingImage: vi.fn(),
  resetBrandingImage: vi.fn(),
}));

import { fetchBrandingImages, resetBrandingImage, uploadBrandingImage, type BrandingImage } from "@/features/settings/api";
import { BrandingPanel } from "@/features/settings/components/BrandingPanel";

const PIXEL = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
const COMPANY: BrandingImage = { slot: "company", label: "Company logo", help: "Help one.", image: "", uploaded: false, last_change: null };
const PRODUCT: BrandingImage = { slot: "suspicious", label: "Suspicious logo", help: "Help two.", image: PIXEL, uploaded: false, last_change: null };

const png = (name = "logo.png", size = 10) => new File([new Uint8Array(size)], name, { type: "image/png" });
const input = (label: string) => screen.getByLabelText(`Upload image for ${label}`);

describe("BrandingPanel", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(fetchBrandingImages).mockResolvedValue([COMPANY, PRODUCT]);
    vi.mocked(uploadBrandingImage).mockResolvedValue({ ...COMPANY, image: PIXEL, uploaded: true });
    vi.mocked(resetBrandingImage).mockResolvedValue(COMPANY);
  });

  it("shows both images with their help and preview", async () => {
    renderWithProviders(<BrandingPanel />);
    expect(await screen.findByRole("heading", { name: "Company logo" })).toBeInTheDocument();
    expect(screen.getByText("Help two.")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: "Current Suspicious logo" })).toHaveAttribute("src", PIXEL);
    expect(screen.getByText("No image")).toBeInTheDocument();
  });

  it("uploads the chosen file and shows it", async () => {
    renderWithProviders(<BrandingPanel />);
    await screen.findByRole("heading", { name: "Company logo" });
    const file = png();
    await userEvent.upload(input("Company logo"), file);
    await waitFor(() => expect(uploadBrandingImage).toHaveBeenCalledWith("company", file));
    expect(await screen.findByRole("img", { name: "Current Company logo" })).toBeInTheDocument();
  });

  it("shows the server's reason for a refused file and keeps the old preview", async () => {
    vi.mocked(uploadBrandingImage).mockRejectedValue({ response: { data: { error: "The picture has too many pixels." } } });
    renderWithProviders(<BrandingPanel />);
    await screen.findByRole("heading", { name: "Company logo" });
    await userEvent.upload(input("Suspicious logo"), png());
    expect(await screen.findByText("The picture has too many pixels.")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: "Current Suspicious logo" })).toHaveAttribute("src", PIXEL);
  });

  it("refuses a file over 1 MB before sending it", async () => {
    renderWithProviders(<BrandingPanel />);
    await screen.findByRole("heading", { name: "Company logo" });
    await userEvent.upload(input("Company logo"), png("big.png", 1_048_577));
    expect(await screen.findByText("The file is larger than 1 MB.")).toBeInTheDocument();
    expect(uploadBrandingImage).not.toHaveBeenCalled();
  });

  it("offers reset only on an uploaded image, and says who changed it", async () => {
    vi.mocked(fetchBrandingImages).mockResolvedValue([
      { ...COMPANY, image: PIXEL, uploaded: true, last_change: { user: "analyst-one", at: "2026-12-25T10:00:00Z", reset: false } },
      PRODUCT,
    ]);
    renderWithProviders(<BrandingPanel />);
    expect(await screen.findByText(/Changed by analyst-one/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reset Suspicious logo to default" })).toBeDisabled();
    await userEvent.click(screen.getByRole("button", { name: "Reset Company logo to default" }));
    await waitFor(() => expect(resetBrandingImage).toHaveBeenCalledWith("company"));
    expect(await screen.findByText("No image")).toBeInTheDocument();
  });

  it("says so when the images cannot be loaded", async () => {
    vi.mocked(fetchBrandingImages).mockRejectedValue({ response: { data: { error: "The image storage cannot be reached. Try again." } } });
    renderWithProviders(<BrandingPanel />);
    expect(await screen.findByRole("alert")).toHaveTextContent("The image storage cannot be reached.");
  });

  it.each(["{Enter}", " "])("opens the file chooser from the keyboard (key %j)", async (key) => {
    renderWithProviders(<BrandingPanel />);
    await screen.findByRole("heading", { name: "Company logo" });
    const clicked = vi.fn((e: Event) => e.preventDefault());
    input("Company logo").addEventListener("click", clicked);
    screen.getAllByRole("button", { name: "Upload image" })[0].focus();
    await userEvent.keyboard(key);
    expect(clicked).toHaveBeenCalledTimes(1);
  });
});
