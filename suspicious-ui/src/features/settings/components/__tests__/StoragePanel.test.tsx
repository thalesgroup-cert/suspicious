import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";

vi.mock("@/features/settings/api", () => ({ fetchStorage: vi.fn(), testStorage: vi.fn(), saveStorage: vi.fn() }));

import { fetchStorage, testStorage } from "@/features/settings/api";
import { StoragePanel } from "@/features/settings/components/StoragePanel";

const SHOWN = {
  provider: "s3", endpoint: "rustfs:9000", public_address: "files.corp.test", region: "", secure: false,
  sign_in: "keys", universe_domain: "",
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
    expect(screen.getByRole("status")).toHaveTextContent("Test finished: 1 OK, 1 failed, 1 not created yet");
  });

  it("keeps a result per purpose when two share a bucket", async () => {
    const shared = [{ purpose: "Feeder submissions", name: "one" }, { purpose: "Web submissions", name: "one" }];
    vi.mocked(fetchStorage).mockResolvedValue({ ...SHOWN, buckets: shared });
    vi.mocked(testStorage).mockResolvedValue({
      error: "",
      buckets: [{ ...shared[0], result: "failed", detail: "no answer" }, { ...shared[1], result: "skipped", detail: "" }],
    });
    renderWithProviders(<StoragePanel />);
    await userEvent.click(await screen.findByRole("button", { name: "Test" }));
    expect(await screen.findByText("Failed: no answer")).toBeInTheDocument();
    expect(screen.getByText("Not tested")).toBeInTheDocument();
  });

  it("shows how the store is signed in to, and a sovereign domain", async () => {
    vi.mocked(fetchStorage).mockResolvedValue({ ...SHOWN, sign_in: "platform", universe_domain: "s3nsapis.fr" });
    renderWithProviders(<StoragePanel />);
    expect(await screen.findByText("Platform identity")).toBeInTheDocument();
    expect(screen.getByText("s3nsapis.fr")).toBeInTheDocument();
  });

  it("shows why the settings cannot be read", async () => {
    vi.mocked(fetchStorage).mockRejectedValue({ response: { data: { error: "Check the secret store." } } });
    renderWithProviders(<StoragePanel />);
    expect(await screen.findByText("Check the secret store.", {}, { timeout: 5000 })).toBeInTheDocument();
  });

  it("says why when the client cannot be set up", async () => {
    vi.mocked(testStorage).mockResolvedValue({ error: "The storage client could not be set up.", buckets: [] });
    renderWithProviders(<StoragePanel />);
    await userEvent.click(await screen.findByRole("button", { name: "Test" }));
    expect(await screen.findByText("The storage client could not be set up.")).toBeInTheDocument();
  });
});
