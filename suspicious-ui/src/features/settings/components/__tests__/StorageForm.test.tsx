import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";

vi.mock("@/features/settings/api", () => ({ saveStorage: vi.fn() }));

import { saveStorage, type StorageSetup } from "@/features/settings/api";
import { StorageForm } from "@/features/settings/components/StorageForm";

const SAVED: StorageSetup = {
  provider: "s3",
  s3: { endpoint: "rustfs:9000", secure: false, region: "", credentials: "keys", access_key: "ak", public_endpoint: "", public_secure: false },
  gcs: { project: "", location: "", credentials: "adc", universe_domain: "", signing_service_account_email: "" },
  buckets: { feeder_bucket: "suspicious-feeder", screenshots_bucket: "from-env" },
  locked: ["screenshots_bucket"], has_secret_key: true, has_service_account_json: false, can_save_secrets: true,
  bundle_host: "rustfs:9000",
};

const refusal = (status: number, data: object) => Object.assign(new Error("refused"), { response: { status, data } });

describe("Storage setup form", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(saveStorage).mockResolvedValue({} as never);
  });

  const save = () => userEvent.click(screen.getByRole("button", { name: "Save" }));

  it("sends the chosen provider's fields and no empty secret", async () => {
    renderWithProviders(<StorageForm saved={SAVED} />);
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(screen.getByLabelText("Screenshots bucket")).toBeDisabled();
    expect(screen.queryByText(/AI_BUNDLE_HOSTS/)).not.toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Region"), "eu");
    await save();
    expect(saveStorage).toHaveBeenCalledWith({
      provider: "s3", s3: { ...SAVED.s3, region: "eu" }, buckets: { feeder_bucket: "suspicious-feeder" },
    });
  });

  it("asks before leaving files behind, then saves with the confirmation", async () => {
    vi.mocked(saveStorage).mockRejectedValueOnce(refusal(409, { confirm: "Existing mails stay." }));
    renderWithProviders(<StorageForm saved={SAVED} />);
    await userEvent.type(screen.getByLabelText("Feeder bucket"), "-2");
    await save();
    expect(await screen.findByText("Existing mails stay.")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Save anyway" }));
    expect(vi.mocked(saveStorage).mock.calls[1][0]).toMatchObject({ confirm: true });
  });

  it("lists the buckets whose test failed", async () => {
    vi.mocked(saveStorage).mockRejectedValue(refusal(400, {
      error: "The storage test failed. Nothing was saved.",
      buckets: [{ purpose: "Avatars", name: "a", result: "failed", detail: "access denied" },
                { purpose: "AI models", name: "m", result: "ok", detail: "" }],
    }));
    renderWithProviders(<StorageForm saved={SAVED} />);
    await userEvent.type(screen.getByLabelText("Secret key"), "s");
    await save();
    expect(await screen.findByText("Avatars (a): access denied")).toBeInTheDocument();
    expect(screen.getByText(/Nothing was saved/)).toBeInTheDocument();
    expect(screen.queryByText(/AI models \(m\)/)).not.toBeInTheDocument();
  });

  it("shows the Google Cloud fields and the line the AI server needs", async () => {
    renderWithProviders(<StorageForm saved={{ ...SAVED, provider: "gcs", bundle_host: "storage.s3nsapis.fr:443" }} />);
    expect(screen.getByLabelText("Universe domain")).toBeInTheDocument();
    expect(screen.queryByLabelText("Endpoint")).not.toBeInTheDocument();
    expect(screen.getByText("AI_BUNDLE_HOSTS=storage.s3nsapis.fr:443")).toBeInTheDocument();
  });
});
