import * as React from "react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";

vi.mock("@/features/workflows/api", async (original) => ({
  ...(await original<typeof import("@/features/workflows/api")>()),
  tryWorkflow: vi.fn(),
  tryPasted: vi.fn(),
}));

import * as api from "@/features/workflows/api";
import TryPanel from "../components/TryPanel";

const run = (over: object = {}) => ({
  workflow: "Mine", version: null, finished_at: "2026-12-17T10:00:00Z", duration_ms: 120, today: "Safe",
  level: "Suspicious", score: 40, confidence: 0.8, points: 7, rule: "points-suspicious", reason: "Seven points.",
  left_out: {}, steps: [{ label: "Lists", status: "done", points: 0, items: [{ item: "", status: "done", detail: "Nothing found", facts: [], sources: [] }] }],
  not_reached: [], reports_expired: false, ...over,
});
const failure = (status: number, data: object) => Object.assign(new Error("x"), { isAxiosError: true, response: { status, data } });

async function tryCase(number = "42") {
  await userEvent.type(screen.getByLabelText("Investigation number"), number);
  await userEvent.click(screen.getByRole("button", { name: "Try" }));
}

describe("TryPanel", () => {
  beforeEach(() => vi.clearAllMocks());

  it("sends the case number and shows the level, the steps and that it ran the saved draft", async () => {
    vi.mocked(api.tryWorkflow).mockResolvedValue(run() as never);
    renderWithProviders(<TryPanel workflowId={5} dirty={false} revision={1} onSaveFirst={vi.fn()} />);
    await tryCase();
    expect(api.tryWorkflow).toHaveBeenCalledWith(5, 42);
    expect(await screen.findByText(/Workflow: Suspicious, 7 points/)).toBeInTheDocument();
    expect(screen.getByText("Lists")).toBeInTheDocument();
    expect(screen.getByText(/The Graph view shows the path it took/)).toBeInTheDocument();
    expect(screen.queryByText(/unsaved changes/i)).not.toBeInTheDocument();
  });

  it("says the reports are gone when the case is old", async () => {
    vi.mocked(api.tryWorkflow).mockResolvedValue(run({ reports_expired: true }) as never);
    renderWithProviders(<TryPanel workflowId={5} dirty={false} revision={1} onSaveFirst={vi.fn()} />);
    await tryCase();
    expect(await screen.findByText("Reports older than 30 days are deleted: those checks ran without them")).toBeInTheDocument();
  });

  it("will not try while there are unsaved changes, and says why", async () => {
    renderWithProviders(<TryPanel workflowId={5} dirty revision={1} onSaveFirst={vi.fn()} />);
    expect(screen.getByText(/unsaved changes are not tried/i)).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Investigation number"), "42");
    expect(screen.getByRole("button", { name: "Try" })).toBeDisabled();
  });

  it("Save and try saves first, then tries the case", async () => {
    vi.mocked(api.tryWorkflow).mockResolvedValue(run() as never);
    const saveFirst = vi.fn().mockResolvedValue(true);
    renderWithProviders(<TryPanel workflowId={5} dirty revision={1} onSaveFirst={saveFirst} />);
    await userEvent.type(screen.getByLabelText("Investigation number"), "42");
    await userEvent.click(screen.getByRole("button", { name: "Save and try" }));
    expect(saveFirst).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(api.tryWorkflow).toHaveBeenCalledWith(5, 42));
  });

  it("Save and try does not try when the save fails", async () => {
    const saveFirst = vi.fn().mockResolvedValue(false);
    renderWithProviders(<TryPanel workflowId={5} dirty revision={1} onSaveFirst={saveFirst} />);
    await userEvent.type(screen.getByLabelText("Investigation number"), "42");
    await userEvent.click(screen.getByRole("button", { name: "Save and try" }));
    expect(saveFirst).toHaveBeenCalledTimes(1);
    expect(api.tryWorkflow).not.toHaveBeenCalled();
  });

  it("does not call a result old when Save and try has just saved the draft", async () => {
    vi.mocked(api.tryWorkflow).mockResolvedValue(run() as never);
    function Saving() {
      const [draft, setDraft] = React.useState({ dirty: true, revision: 1 });
      return (
        <TryPanel workflowId={5} dirty={draft.dirty} revision={draft.revision}
          onSaveFirst={async () => { setDraft({ dirty: false, revision: 2 }); return true; }} />
      );
    }
    renderWithProviders(<Saving />);
    await userEvent.type(screen.getByLabelText("Investigation number"), "42");
    await userEvent.click(screen.getByRole("button", { name: "Save and try" }));
    expect(await screen.findByText(/Workflow: Suspicious/)).toBeInTheDocument();
    expect(screen.queryByText("The draft was changed since this try.")).not.toBeInTheDocument();
    expect(screen.getByText(/The Graph view shows the path it took/)).toBeInTheDocument();
  });

  it("says the result is from before once the draft has a new revision", async () => {
    vi.mocked(api.tryWorkflow).mockResolvedValue(run() as never);
    const view = renderWithProviders(<TryPanel workflowId={5} dirty={false} revision={1} onSaveFirst={vi.fn()} />);
    await tryCase();
    await screen.findByText(/Workflow: Suspicious/);
    expect(screen.queryByText(/changed since this try/)).not.toBeInTheDocument();
    view.rerender(<TryPanel workflowId={5} dirty={false} revision={2} onSaveFirst={vi.fn()} />);
    expect(await screen.findByText("The draft was changed since this try.")).toBeInTheDocument();
  });

  it("drops the line about the graph once the result is from an earlier draft", async () => {
    vi.mocked(api.tryWorkflow).mockResolvedValue(run() as never);
    const view = renderWithProviders(<TryPanel workflowId={5} dirty={false} revision={1} onSaveFirst={vi.fn()} />);
    await tryCase();
    await screen.findByText(/Workflow: Suspicious/);
    expect(screen.getByText(/The Graph view shows the path it took/)).toBeInTheDocument();
    view.rerender(<TryPanel workflowId={5} dirty={false} revision={2} onSaveFirst={vi.fn()} />);
    await screen.findByText("The draft was changed since this try.");
    expect(screen.queryByText(/The Graph view shows the path it took/)).not.toBeInTheDocument();
  });

  it("tries a pasted mail and says it is not stored", async () => {
    vi.mocked(api.tryPasted).mockResolvedValue(run({ today: null }) as never);
    renderWithProviders(<TryPanel workflowId={5} dirty={false} revision={1} onSaveFirst={vi.fn()} />);
    await userEvent.click(screen.getByRole("button", { name: "A pasted mail" }));
    expect(screen.getByRole("button", { name: "Try" })).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Mail text"), "Subject: hello");
    expect(screen.getByText(/nothing is stored/i)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Try" }));
    expect(api.tryPasted).toHaveBeenCalledWith(5, "Subject: hello");
    expect(api.tryWorkflow).not.toHaveBeenCalled();
    expect(await screen.findByText(/Workflow: Suspicious/)).toBeInTheDocument();
  });

  it("keeps the case number and the pasted text apart when switching", async () => {
    renderWithProviders(<TryPanel workflowId={5} dirty={false} revision={1} onSaveFirst={vi.fn()} />);
    await userEvent.type(screen.getByLabelText("Investigation number"), "42");
    await userEvent.click(screen.getByRole("button", { name: "A pasted mail" }));
    await userEvent.type(screen.getByLabelText("Mail text"), "x");
    await userEvent.click(screen.getByRole("button", { name: "A past case" }));
    expect(screen.getByLabelText("Investigation number")).toHaveValue(42);
  });

  it("Save and try works for a pasted mail too", async () => {
    vi.mocked(api.tryPasted).mockResolvedValue(run() as never);
    const saveFirst = vi.fn().mockResolvedValue(true);
    renderWithProviders(<TryPanel workflowId={5} dirty revision={1} onSaveFirst={saveFirst} />);
    await userEvent.click(screen.getByRole("button", { name: "A pasted mail" }));
    await userEvent.type(screen.getByLabelText("Mail text"), "Subject: hi");
    await userEvent.click(screen.getByRole("button", { name: "Save and try" }));
    await waitFor(() => expect(api.tryPasted).toHaveBeenCalledWith(5, "Subject: hi"));
  });

  it("says nothing about a tried draft before there is a result", () => {
    renderWithProviders(<TryPanel workflowId={5} dirty={false} revision={1} onSaveFirst={vi.fn()} />);
    expect(screen.queryByText(/Tried on the saved draft/)).not.toBeInTheDocument();
  });

  it("marks the result as out of date while there are unsaved changes", async () => {
    vi.mocked(api.tryWorkflow).mockResolvedValue(run() as never);
    const view = renderWithProviders(<TryPanel workflowId={5} dirty={false} revision={1} onSaveFirst={vi.fn()} />);
    await tryCase();
    await screen.findByText(/Workflow: Suspicious/);
    view.rerender(<TryPanel workflowId={5} dirty revision={1} onSaveFirst={vi.fn()} />);
    expect(screen.getByText("This result is of the saved draft, not of your changes.")).toBeInTheDocument();
  });

  it("shows not found for a 404", async () => {
    vi.mocked(api.tryWorkflow).mockRejectedValue(failure(404, { detail: "Investigation not found." }));
    renderWithProviders(<TryPanel workflowId={5} dirty={false} revision={1} onSaveFirst={vi.fn()} />);
    await tryCase();
    expect(await screen.findByText("Investigation not found.")).toBeInTheDocument();
  });

  it("offers the suggested cases when the number is not found, and a click fills the number in", async () => {
    vi.mocked(api.tryWorkflow).mockRejectedValue(failure(404, { detail: "Investigation not found.", suggestions: [570, 569] }));
    renderWithProviders(<TryPanel workflowId={5} dirty={false} revision={1} onSaveFirst={vi.fn()} />);
    await tryCase("99999999");
    expect(await screen.findByText("Investigation not found.")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Use #569" }));
    expect(screen.getByLabelText("Investigation number")).toHaveValue(569);
  });

  it("says no case is available when the 404 has no suggestion", async () => {
    vi.mocked(api.tryWorkflow).mockRejectedValue(failure(404, { detail: "Investigation not found.", suggestions: [] }));
    renderWithProviders(<TryPanel workflowId={5} dirty={false} revision={1} onSaveFirst={vi.fn()} />);
    await tryCase();
    expect(await screen.findByText("Investigation not found.")).toBeInTheDocument();
    expect(screen.queryByText(/Recent mail cases/)).not.toBeInTheDocument();
  });

  it("lists the problems of the workflow for a 400", async () => {
    vi.mocked(api.tryWorkflow).mockRejectedValue(failure(400, {
      detail: "The workflow has problems.", problems: [{ block: "a", message: "A has no way out" }, { block: "b", message: "B is not reached" }],
    }));
    renderWithProviders(<TryPanel workflowId={5} dirty={false} revision={1} onSaveFirst={vi.fn()} />);
    await tryCase();
    expect(await screen.findByText("A has no way out")).toBeInTheDocument();
    expect(screen.getByText("B is not reached")).toBeInTheDocument();
  });

  it("shows the server's message for a 429", async () => {
    vi.mocked(api.tryWorkflow).mockRejectedValue(failure(429, { detail: "Your previous try is still running." }));
    renderWithProviders(<TryPanel workflowId={5} dirty={false} revision={1} onSaveFirst={vi.fn()} />);
    await tryCase();
    expect(await screen.findByText("Your previous try is still running.")).toBeInTheDocument();
  });

  it("does not send an empty or non-positive number", async () => {
    renderWithProviders(<TryPanel workflowId={5} dirty={false} revision={1} onSaveFirst={vi.fn()} />);
    expect(screen.getByRole("button", { name: "Try" })).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Investigation number"), "0");
    expect(screen.getByRole("button", { name: "Try" })).toBeDisabled();
  });

  it("drops an old refusal once the draft is saved again", async () => {
    vi.mocked(api.tryWorkflow).mockRejectedValue(failure(404, { detail: "Investigation not found." }));
    const view = renderWithProviders(<TryPanel workflowId={5} dirty={false} revision={1} onSaveFirst={vi.fn()} />);
    await tryCase();
    expect(await screen.findByText("Investigation not found.")).toBeInTheDocument();
    view.rerender(<TryPanel workflowId={5} dirty={false} revision={2} onSaveFirst={vi.fn()} />);
    await waitFor(() => expect(screen.queryByText("Investigation not found.")).not.toBeInTheDocument());
  });
});
