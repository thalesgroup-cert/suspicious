import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";

vi.mock("@/features/workflows/api", async (original) => ({
  ...(await original<typeof import("@/features/workflows/api")>()),
  createWorkflow: vi.fn(),
}));

import * as api from "@/features/workflows/api";
import ImportDialog from "../components/ImportDialog";
import type { Definition } from "../model";
import { fileName, readFile, toFile } from "../transfer";

const definition: Definition = {
  blocks: { start: { type: "start" }, end: { type: "end" } }, links: [{ from: "start", way: "next", to: "end" }],
};
const upload = async (text: string) =>
  userEvent.upload(screen.getByLabelText("Workflow file"), new File([text], "w.json", { type: "application/json" }));

describe("workflow files", () => {
  it("reads back what it wrote", () => {
    expect(readFile(toFile("Mine", definition))).toEqual({ name: "Mine", definition });
    expect(fileName("My mail / check!")).toBe("my-mail-check.workflow.json");
  });

  it("refuses a file that is not a workflow export", () => {
    for (const text of ["not json", "[]", "{}", JSON.stringify({ format: "other", definition })]) {
      expect(() => readFile(text)).toThrow("This is not a workflow file.");
    }
  });
});

describe("ImportDialog", () => {
  beforeEach(() => vi.clearAllMocks());

  it("takes the name from the file and creates the workflow", async () => {
    vi.mocked(api.createWorkflow).mockResolvedValue({ id: 9 } as never);
    renderWithProviders(<ImportDialog open onClose={() => undefined} />);
    await upload(toFile("Mine", definition));
    await waitFor(() => expect(screen.getByLabelText(/^Name/)).toHaveValue("Mine"));
    await userEvent.click(screen.getByRole("button", { name: "Import" }));
    expect(vi.mocked(api.createWorkflow).mock.calls[0][0]).toEqual({ name: "Mine", definition });
  });

  it("says why a file cannot be read, and will not import it", async () => {
    renderWithProviders(<ImportDialog open onClose={() => undefined} />);
    await upload("nonsense");
    expect(await screen.findByText("This is not a workflow file.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Import" })).toBeDisabled();
  });

  it("drops the name of the file before when the next one cannot be read", async () => {
    renderWithProviders(<ImportDialog open onClose={() => undefined} />);
    await upload(toFile("Mine", definition));
    await waitFor(() => expect(screen.getByLabelText(/^Name/)).toHaveValue("Mine"));
    await upload("nonsense");
    await waitFor(() => expect(screen.getByLabelText(/^Name/)).toHaveValue(""));
  });

  it("shows the server's reasons for refusing it", async () => {
    vi.mocked(api.createWorkflow).mockRejectedValue(Object.assign(new Error("x"), {
      response: { status: 400, data: { detail: "The file is not a valid workflow.", problems: [{ block: "a", message: "Unknown check 'x'." }] } },
    }));
    renderWithProviders(<ImportDialog open onClose={() => undefined} />);
    await upload(toFile("Mine", definition));
    await userEvent.click(await screen.findByRole("button", { name: "Import" }));
    expect(await screen.findByText("Unknown check 'x'.")).toBeInTheDocument();
  });

  it("drops the refusal once the name is changed", async () => {
    vi.mocked(api.createWorkflow).mockRejectedValue(Object.assign(new Error("x"), {
      response: { status: 400, data: { detail: "That name is taken.", problems: [] } },
    }));
    renderWithProviders(<ImportDialog open onClose={() => undefined} />);
    await upload(toFile("Mine", definition));
    await userEvent.click(await screen.findByRole("button", { name: "Import" }));
    expect(await screen.findByText("That name is taken.")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText(/^Name/), "2");
    expect(screen.queryByText("That name is taken.")).not.toBeInTheDocument();
  });
});
