import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";

import { createTestQueryClient, renderWithProviders } from "@/test/utils";
import { getWorkflowRun, type WorkflowItem, type WorkflowRun, type WorkflowStep } from "@/features/investigation/api";
import { WorkflowRunSection } from "../WorkflowRunSection";
import { fmtDateTime } from "@/shared/lib/scoreUtils";

vi.mock("@/features/investigation/api", () => ({ getWorkflowRun: vi.fn() }));
const get = vi.mocked(getWorkflowRun);

const item = (over: Partial<WorkflowItem> = {}): WorkflowItem =>
  ({ item: "", status: "done", facts: [], sources: [], detail: "", ...over });
const step = (label: string, over: Partial<WorkflowStep> = {}): WorkflowStep =>
  ({ label, layer: "base", status: "done", way: "done", points: 0, items: [item()], ...over });
const run = (over: Partial<WorkflowRun> = {}): WorkflowRun => ({
  workflow: "Starter mail", version: 1, finished_at: "2026-12-14T10:00:00Z", duration_ms: 2100, today: "Suspicious",
  level: "Dangerous", score: 8, confidence: 80, points: 16, rule: "points-dangerous",
  reason: "The facts add up to 16 points.", left_out: {}, steps: [], not_reached: [], ...over,
});

const row = async (label: string) => (await screen.findByText(label, { exact: false, selector: "[data-step]" })).closest("li")!;

beforeEach(() => { get.mockReset(); });

describe("WorkflowRunSection", () => {
  it("shows both verdicts and says the case is unchanged", async () => {
    get.mockResolvedValue(run({ steps: [step("Allow and deny lists")] }));
    renderWithProviders(<WorkflowRunSection caseId={7} />);
    expect(await screen.findByRole("heading", { name: "Workflow comparison" })).toBeInTheDocument();
    expect(screen.getByText("At the time of the run: Suspicious")).toBeInTheDocument();
    expect(screen.getByText(fmtDateTime("2026-12-14T10:00:00Z"), { exact: false })).toBeInTheDocument();
    expect(screen.queryByText(/^Today/)).toBeNull();
    expect(screen.queryByText(/^Not reached/)).toBeNull();
    expect(screen.getByText("Workflow: Dangerous, 16 points")).toBeInTheDocument();
    expect(screen.getByText("The workflow does not change this case.")).toBeInTheDocument();
    expect(screen.getByText("Starter mail, version 1 · 2 s", { exact: false })).toBeInTheDocument();
    expect(screen.getByText("Decided by: 15 points or more")).toBeInTheDocument();
    expect(await row("Allow and deny lists")).toHaveTextContent("Nothing found");
    expect(get).toHaveBeenCalledWith(7);
  });

  it("says there was no verdict when none was frozen", async () => {
    get.mockResolvedValue(run({ today: "" }));
    renderWithProviders(<WorkflowRunSection caseId={7} />);
    expect(await screen.findByText("At the time of the run: no verdict")).toBeInTheDocument();
  });

  it.each([
    ["there is no run", () => Promise.resolve(null)],
    ["the case is not found", () => Promise.reject({ response: { status: 404 } })],
  ])("renders nothing when %s", async (_, answer) => {
    get.mockImplementation(answer);
    const queryClient = createTestQueryClient();
    renderWithProviders(<WorkflowRunSection caseId={7} />, { queryClient });
    await waitFor(() => expect(get).toHaveBeenCalled());
    await waitFor(() => expect(queryClient.isFetching()).toBe(0));
    expect(screen.queryByText("Workflow comparison")).toBeNull();
  });

  it("names the checks the run never reached", async () => {
    get.mockResolvedValue(run({ rule: "deny-listed", not_reached: ["Headers", "Links"] }));
    renderWithProviders(<WorkflowRunSection caseId={7} />);
    expect(await screen.findByText("Not reached: Headers, Links")).toBeInTheDocument();
  });

  it.each([
    ["the server fails", { response: { status: 500 } }],
    ["there is no response", new Error("Network Error")],
  ])("says when a run could not be loaded because %s", async (_, error) => {
    get.mockRejectedValue(error);
    renderWithProviders(<WorkflowRunSection caseId={7} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load the workflow comparison.");
  });

  it("shows mail text as text", async () => {
    const evil = "<img src=x onerror=alert(1)>";
    get.mockResolvedValue(run({ steps: [step("Links", {
      points: 10,
      items: [item({ item: evil, facts: [{ points: 10, note: "[x](http://evil.example)" }] }), item({ item: "http://evil.example/" })],
    })] }));
    renderWithProviders(<WorkflowRunSection caseId={7} />);
    expect((await screen.findAllByText(evil)).length).toBeGreaterThan(0);
    expect(screen.queryByRole("img")).toBeNull();
    expect(screen.queryByRole("link")).toBeNull();
  });

  it("tells a skipped or failed check apart from one that found nothing", async () => {
    get.mockResolvedValue(run({ steps: [
      step("Attachments", { status: "nothing", items: [item({ status: "nothing" })] }),
      step("Reputation sources", { status: "skipped", items: [item({ status: "skipped", detail: "no stored reports" })] }),
      step("Headers", { status: "failed", points: 6, items: [
        item({ facts: [{ points: 6, note: "DMARC failed" }] }), item({ status: "failed", detail: "not read: received" }),
      ] }),
      step("Domains", { status: "no_data", items: [item({ status: "no_data", detail: "no From" })] }),
    ] }));
    renderWithProviders(<WorkflowRunSection caseId={7} />);
    expect(await row("Attachments")).toHaveTextContent("Nothing to check");
    expect(await row("Reputation sources")).toHaveTextContent("Skipped: no stored reports");
    const headers = await row("Headers");
    expect(headers).toHaveTextContent("Failed for 1 of 2: not read: received");
    expect(headers).toHaveTextContent("+6 DMARC failed");
    expect(await row("Domains")).toHaveTextContent("No data: no From");
    for (const label of ["Reputation sources", "Headers", "Domains"]) {
      expect(await row(label)).not.toHaveTextContent("Nothing found");
    }
  });

  it("shows an item's detail beside its facts, unless the facts already say it", async () => {
    const hit = (detail: string, ...notes: string[]) => item({ detail, facts: notes.map((note) => ({ points: 0, note })) });
    get.mockResolvedValue(run({ steps: [
      step("Known in MISP", { items: [hit("1 hit: MISP event 500", "Listed by another source."), hit("1 hit: MISP event 501", "Listed by another source.")] }),
      step("YARA rules", { items: [hit("a/one, b/two", "A rule matched: a/one", "A rule matched: b/two")] }),
    ] }));
    renderWithProviders(<WorkflowRunSection caseId={7} />);
    const misp = await row("Known in MISP");
    expect(misp).toHaveTextContent("1 hit: MISP event 500");
    expect(misp).toHaveTextContent("1 hit: MISP event 501");
    expect(await row("YARA rules")).not.toHaveTextContent("a/one, b/two");
  });

  it("does not call an item clear when no source gave a verdict, and names flagging or failed sources", async () => {
    get.mockResolvedValue(run({ steps: [
      step("Silent", { items: [item({ sources: [{ name: "A", verdict: "no-data" }] })] }),
      step("Partly", { items: [item({ item: "a", sources: [{ name: "A", verdict: "clean" }] }), item({ item: "b", sources: [{ name: "A", verdict: "no-data" }] })] }),
      step("Flagged", { items: [item({ sources: [{ name: "Scanner", verdict: "malicious" }, { name: "B", verdict: "failed" }] })] }),
    ] }));
    renderWithProviders(<WorkflowRunSection caseId={7} />);
    expect(await row("Silent")).toHaveTextContent("No verdict from any source");
    expect(await row("Silent")).not.toHaveTextContent("Nothing found");
    expect(await row("Partly (2)")).toHaveTextContent("No verdict from any source for 1 of 2");
    expect(await row("Flagged")).toHaveTextContent("Scanner: malicious");
    expect(await row("Flagged")).toHaveTextContent("1 source failed");
  });

  it("counts the items, keeps the others in a details element and reports what was not checked", async () => {
    get.mockResolvedValue(run({
      left_out: { link: 280, domain: 1 },
      steps: [step("Links", { points: 10, items: [
        item({ item: "http://a.example/", facts: [{ points: 10, note: "worst" }] }),
        item({ item: "http://b.example/", facts: [{ points: 3, note: "lesser" }] }),
      ] })],
    }));
    renderWithProviders(<WorkflowRunSection caseId={7} />);
    const links = await row("Links (2)");
    expect(within(links).getByText("+10 worst")).toBeInTheDocument();
    const details = links.querySelector("details")!;
    expect(details).not.toHaveAttribute("open");
    expect(within(details).getByText("1 more in Links")).toBeInTheDocument();
    expect(within(details).getByText("http://b.example/")).toBeInTheDocument();
    expect(screen.getByText("280 more links not checked")).toBeInTheDocument();
    expect(screen.getByText("1 more domain not checked")).toBeInTheDocument();
  });
});
