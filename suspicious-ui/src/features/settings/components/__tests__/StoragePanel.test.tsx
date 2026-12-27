import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";

vi.mock("@/features/settings/api", () => ({ fetchStorage: vi.fn(), testStorage: vi.fn() }));

import { fetchStorage, testStorage } from "@/features/settings/api";
import { StoragePanel } from "@/features/settings/components/StoragePanel";

const SHOWN = {
  provider: "s3", endpoint: "rustfs:9000", public_address: "files.corp.test", region: "", secure: false,
  buckets: [
    { purpose: "Feeder submissions", name: "suspicious-feeder" },
    { purpose: "Avatars", name: "suspicious-avatars" },
    { purpose: "AI datasets", name: "ai-datasets" },
  ],
};

describe("Storage settings", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(fetchStorage).mockResolvedValue(SHOWN);
    vi.mocked(testStorage).mockResolvedValue({
      error: "",
      buckets: [
        { ...SHOWN.buckets[0], result: "ok", detail: "" },
        { ...SHOWN.buckets[1], result: "failed", detail: "access denied" },
        { ...SHOWN.buckets[2], result: "missing", detail: "" },
      ],
    });
  });

  it("shows the store and its buckets, then the result of the test for each", async () => {
    renderWithProviders(<StoragePanel />);
    expect(await screen.findByText("rustfs:9000")).toBeInTheDocument();
    expect(screen.getByText("suspicious-avatars")).toBeInTheDocument();
    expect(testStorage).not.toHaveBeenCalled();

    await userEvent.click(screen.getByRole("button", { name: "Test" }));

    expect(await screen.findByText("OK")).toBeInTheDocument();
    expect(screen.getByText("Failed: access denied")).toBeInTheDocument();
    expect(screen.getByText("Not created yet")).toBeInTheDocument();
  });

  it("says why when the client cannot be set up", async () => {
    vi.mocked(testStorage).mockResolvedValue({ error: "The storage client could not be set up.", buckets: [] });
    renderWithProviders(<StoragePanel />);
    await userEvent.click(await screen.findByRole("button", { name: "Test" }));
    expect(await screen.findByText("The storage client could not be set up.")).toBeInTheDocument();
  });
});
