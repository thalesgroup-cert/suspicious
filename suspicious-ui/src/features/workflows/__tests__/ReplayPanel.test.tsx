import { describe, it, expect, vi, beforeEach } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";

vi.mock("@/features/workflows/api", async (original) => ({
  ...(await original<typeof import("@/features/workflows/api")>()),
  startReplay: vi.fn(),
  getReplay: vi.fn(),
}));

import * as api from "@/features/workflows/api";
import ReplayPanel from "../components/ReplayPanel";

const failure = (status: number, data: object) => Object.assign(new Error("x"), { isAxiosError: true, response: { status, data } });
const done = (rows: object[]) => ({ state: "done", total: rows.length, done: rows.length, rows });

describe("ReplayPanel", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    sessionStorage.clear();
    vi.mocked(api.startReplay).mockResolvedValue({ job: "j1", total: 2 });
  });

  it("asks for the number of cases, starts the replay with it and shows the progress", async () => {
    vi.mocked(api.getReplay).mockResolvedValue({ state: "running", total: 2, done: 1, rows: [] });
    renderWithProviders(<ReplayPanel workflowId={5} dirty={false} onSaveFirst={vi.fn()} />);
    const count = screen.getByLabelText("Number of recent cases");
    await userEvent.clear(count);
    await userEvent.type(count, "20");
    await userEvent.click(screen.getByRole("button", { name: "Replay" }));
    expect(api.startReplay).toHaveBeenCalledWith(5, 20);
    expect(await screen.findByText("1 of 2 cases")).toBeInTheDocument();
    expect(screen.getByRole("progressbar", { name: "Replay progress" })).toHaveAttribute("aria-valuenow", "50");
  });

  it("lists today's verdict beside the draft's and counts the ones that changed", async () => {
    vi.mocked(api.getReplay).mockResolvedValue(done([
      { case_id: 11, today: "Safe", level: "Dangerous", points: 20, changed: true, reports_expired: false },
      { case_id: 12, today: "Safe", level: "Safe", points: 0, changed: false, reports_expired: false },
    ]) as never);
    renderWithProviders(<ReplayPanel workflowId={5} dirty={false} onSaveFirst={vi.fn()} />);
    await userEvent.click(screen.getByRole("button", { name: "Replay" }));
    const table = await screen.findByRole("table", { name: "Verdicts of the draft on past cases" });
    const rows = within(table).getAllByRole("row");
    expect(within(rows[1]).getByText("#11")).toBeInTheDocument();
    expect(within(rows[1]).getByText("Changed")).toBeInTheDocument();
    expect(within(rows[2]).queryByText("Changed")).not.toBeInTheDocument();
    expect(screen.getByText("1 of 2 cases changed")).toBeInTheDocument();
  });

  it("marks a change on a case whose reports are deleted as maybe not the draft's doing", async () => {
    vi.mocked(api.getReplay).mockResolvedValue(done([
      { case_id: 11, today: "Safe", level: "Dangerous", points: 20, changed: true, reports_expired: true },
    ]) as never);
    renderWithProviders(<ReplayPanel workflowId={5} dirty={false} onSaveFirst={vi.fn()} />);
    await userEvent.click(screen.getByRole("button", { name: "Replay" }));
    expect(await screen.findByText("Reports deleted: this may not be the draft's doing")).toBeInTheDocument();
    expect(screen.getByText("1 of 1 cases changed, 1 of them with deleted reports")).toBeInTheDocument();
  });

  it("shows a case that could not run with its reason", async () => {
    vi.mocked(api.getReplay).mockResolvedValue(done([{ case_id: 11, today: "Safe", error: "This case could not be run." }]) as never);
    renderWithProviders(<ReplayPanel workflowId={5} dirty={false} onSaveFirst={vi.fn()} />);
    await userEvent.click(screen.getByRole("button", { name: "Replay" }));
    expect(await screen.findByText("This case could not be run.")).toBeInTheDocument();
  });

  it("picks the replay up again after a reload", async () => {
    vi.mocked(api.getReplay).mockResolvedValue({ state: "running", total: 2, done: 1, rows: [] });
    const first = renderWithProviders(<ReplayPanel workflowId={5} dirty={false} onSaveFirst={vi.fn()} />);
    await userEvent.click(screen.getByRole("button", { name: "Replay" }));
    expect(await screen.findByText("1 of 2 cases")).toBeInTheDocument();
    first.unmount();
    renderWithProviders(<ReplayPanel workflowId={5} dirty={false} onSaveFirst={vi.fn()} />);
    expect(await screen.findByText("1 of 2 cases")).toBeInTheDocument();
    expect(api.getReplay).toHaveBeenLastCalledWith(5, "j1");
    expect(api.startReplay).toHaveBeenCalledTimes(1);
  });

  it("does not show the progress of the last replay while the next one is starting", async () => {
    vi.mocked(api.getReplay).mockResolvedValue(done([{ case_id: 11, today: "Safe", level: "Safe", points: 0, changed: false, comparable: true }]) as never);
    renderWithProviders(<ReplayPanel workflowId={5} dirty={false} onSaveFirst={vi.fn()} />);
    await userEvent.click(screen.getByRole("button", { name: "Replay" }));
    expect(await screen.findByText("1 of 1 cases")).toBeInTheDocument();
    vi.mocked(api.startReplay).mockReturnValue(new Promise(() => undefined));
    await userEvent.click(screen.getByRole("button", { name: "Replay" }));
    await waitFor(() => expect(screen.queryByText("1 of 1 cases")).not.toBeInTheDocument());
  });

  it("does not resume the replay of another workflow", async () => {
    sessionStorage.setItem("workflow-replay:6", "other");
    vi.mocked(api.getReplay).mockResolvedValue({ state: "running", total: 2, done: 1, rows: [] });
    renderWithProviders(<ReplayPanel workflowId={5} dirty={false} onSaveFirst={vi.fn()} />);
    expect(screen.queryByRole("progressbar", { name: "Replay progress" })).not.toBeInTheDocument();
    expect(api.getReplay).not.toHaveBeenCalled();
  });

  it("forgets a replay the server no longer has, without an error", async () => {
    sessionStorage.setItem("workflow-replay:5", "old");
    vi.mocked(api.getReplay).mockRejectedValue(failure(404, { detail: "Replay not found." }));
    renderWithProviders(<ReplayPanel workflowId={5} dirty={false} onSaveFirst={vi.fn()} />);
    await waitFor(() => expect(sessionStorage.getItem("workflow-replay:5")).toBeNull());
    expect(screen.queryByText(/could not be read/)).not.toBeInTheDocument();
  });

  it("shows the date of each case and says a verdict it cannot compare with", async () => {
    vi.mocked(api.getReplay).mockResolvedValue(done([
      { case_id: 11, today: "Failure", level: "Safe", points: 0, changed: false, comparable: false, created: "2026-12-07T10:00:00Z" },
    ]) as never);
    renderWithProviders(<ReplayPanel workflowId={5} dirty={false} onSaveFirst={vi.fn()} />);
    await userEvent.click(screen.getByRole("button", { name: "Replay" }));
    expect(await screen.findByText("2026-12-07")).toBeInTheDocument();
    expect(screen.getByText("Not compared: today's verdict is Failure")).toBeInTheDocument();
    expect(screen.getByText("0 of 1 cases changed")).toBeInTheDocument();
  });

  it("says the results on screen are of an earlier draft once there are unsaved changes", async () => {
    vi.mocked(api.getReplay).mockResolvedValue(done([{ case_id: 11, today: "Safe", level: "Safe", points: 0, changed: false, comparable: true }]) as never);
    const view = renderWithProviders(<ReplayPanel workflowId={5} dirty={false} onSaveFirst={vi.fn()} />);
    await userEvent.click(screen.getByRole("button", { name: "Replay" }));
    await screen.findByRole("table", { name: "Verdicts of the draft on past cases" });
    expect(screen.queryByText(/before your changes/)).not.toBeInTheDocument();
    view.rerender(<ReplayPanel workflowId={5} dirty onSaveFirst={vi.fn()} />);
    expect(await screen.findByText("These results are from the draft before your changes.")).toBeInTheDocument();
  });

  it("keeps the earlier results on screen, marked as earlier, until the new replay is done", async () => {
    vi.mocked(api.getReplay).mockResolvedValueOnce(done([{ case_id: 11, today: "Safe", level: "Safe", points: 0, changed: false, comparable: true }]) as never);
    renderWithProviders(<ReplayPanel workflowId={5} dirty={false} onSaveFirst={vi.fn()} />);
    await userEvent.click(screen.getByRole("button", { name: "Replay" }));
    await screen.findByText("#11");
    vi.mocked(api.startReplay).mockResolvedValue({ job: "j2", total: 3 });
    vi.mocked(api.getReplay).mockImplementation(async (_id, job) =>
      (job === "j1" ? done([{ case_id: 11, today: "Safe", level: "Safe", points: 0, changed: false, comparable: true }])
        : { state: "running", total: 3, done: 0, rows: [] }) as never);
    await userEvent.click(screen.getByRole("button", { name: "Replay" }));
    expect(await screen.findByText("0 of 3 cases")).toBeInTheDocument();
    expect(screen.getByText("#11")).toBeInTheDocument();
    expect(screen.getByText("These results are from the replay before this one.")).toBeInTheDocument();
  });

  it("saves first when there are unsaved changes, and does not start if the save fails", async () => {
    const saveFirst = vi.fn().mockResolvedValue(false);
    renderWithProviders(<ReplayPanel workflowId={5} dirty onSaveFirst={saveFirst} />);
    expect(screen.queryByRole("button", { name: "Replay" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Save and replay" }));
    expect(saveFirst).toHaveBeenCalledTimes(1);
    expect(api.startReplay).not.toHaveBeenCalled();
  });

  it("says why it was refused", async () => {
    vi.mocked(api.startReplay).mockRejectedValue(failure(429, { detail: "Your previous replay is still running." }));
    renderWithProviders(<ReplayPanel workflowId={5} dirty={false} onSaveFirst={vi.fn()} />);
    await userEvent.click(screen.getByRole("button", { name: "Replay" }));
    await waitFor(() => expect(screen.getByText("Your previous replay is still running.")).toBeInTheDocument());
  });

  it("says when the replay failed on the server", async () => {
    vi.mocked(api.getReplay).mockResolvedValue({ state: "failed", total: 2, done: 1, rows: [] });
    renderWithProviders(<ReplayPanel workflowId={5} dirty={false} onSaveFirst={vi.fn()} />);
    await userEvent.click(screen.getByRole("button", { name: "Replay" }));
    expect(await screen.findByText("The replay stopped before it finished.")).toBeInTheDocument();
  });

  it("marks the table once the draft has been saved again", async () => {
    vi.mocked(api.getReplay).mockResolvedValue(done([{ case_id: 11, today: "Safe", level: "Safe", points: 0, changed: false }]) as never);
    const view = renderWithProviders(<ReplayPanel workflowId={5} dirty={false} revision={1} onSaveFirst={vi.fn()} />);
    await userEvent.click(screen.getByRole("button", { name: "Replay" }));
    await screen.findByRole("table", { name: "Verdicts of the draft on past cases" });
    expect(screen.queryByText(/saved again since this replay/)).not.toBeInTheDocument();
    view.rerender(<ReplayPanel workflowId={5} dirty={false} revision={2} onSaveFirst={vi.fn()} />);
    expect(await screen.findByText("The draft was saved again since this replay.")).toBeInTheDocument();
  });

  it("shows the count of the replay it picked up after a reload", async () => {
    sessionStorage.setItem("workflow-replay:5", "j1");
    vi.mocked(api.getReplay).mockResolvedValue(done([1, 2, 3].map((n) => ({ case_id: n, today: "Safe", level: "Safe", points: 0 }))) as never);
    renderWithProviders(<ReplayPanel workflowId={5} dirty={false} revision={1} onSaveFirst={vi.fn()} />);
    await screen.findByRole("table", { name: "Verdicts of the draft on past cases" });
    expect(screen.getByLabelText("Number of recent cases")).toHaveValue(3);
  });

  it("keeps the number asked for when fewer cases were found for a new replay", async () => {
    vi.mocked(api.startReplay).mockResolvedValue({ job: "j1", total: 37 });
    vi.mocked(api.getReplay).mockResolvedValue(done(Array.from({ length: 37 }, (_, n) => ({ case_id: n + 1, today: "Safe", level: "Safe", points: 0 }))) as never);
    renderWithProviders(<ReplayPanel workflowId={5} dirty={false} revision={1} onSaveFirst={vi.fn()} />);
    const count = screen.getByLabelText("Number of recent cases");
    await userEvent.clear(count);
    await userEvent.type(count, "200");
    await userEvent.click(screen.getByRole("button", { name: "Replay" }));
    await screen.findByText("37 of 37 cases");
    expect(count).toHaveValue(200);
  });
});
