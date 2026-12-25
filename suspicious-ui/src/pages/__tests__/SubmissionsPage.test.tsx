import { describe, it, expect, vi, beforeEach, afterAll } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { QueryClient } from "@tanstack/react-query";
import { useLocation, useNavigate, useNavigationType } from "react-router";
import userEvent from "@testing-library/user-event";
import { renderWithProviders } from "@/test/utils";
import { fixtureMe, fixtureSubmissionsList } from "@/test/fixtures";

vi.mock("@/api/auth", () => ({
  getMe: vi.fn(),
  hydrateColorsAfterSso: vi.fn(),
  hydrateAppearanceFromMe: vi.fn(),
}));

vi.mock("@/features/submissions/api", () => ({
  listSubmissions: vi.fn(),
  getSubmissionDetails: vi.fn(),
  challengeSubmission: vi.fn(),
  analyzeUrl: vi.fn().mockResolvedValue({ status: "queued", url_id: 0 }),
  getAboutDomains: vi.fn().mockResolvedValue({ enabled: false, elevated: false, domains: [] }),
  buildSortOrdering: vi.fn(
    (field: string, dir: string) => `${dir === "asc" ? "" : "-"}${field}`
  ),
}));

vi.mock("@/features/comments/api", () => ({
  getCaseComments: vi.fn().mockResolvedValue([]),
  addCaseComment: vi.fn().mockResolvedValue({
    id: 1, author_email: "me@example.com", body: "checking on this", is_internal: false, created_at: "2026-07-09T10:00:00Z",
  }),
}));


import { getMe } from "@/api/auth";
import { listSubmissions, challengeSubmission, getSubmissionDetails } from "@/features/submissions/api";
import { addCaseComment, getCaseComments } from "@/features/comments/api";
import SubmissionsPage from "../SubmissionsPage";

// Tests run in a real browser whose default viewport is narrow: pin the breakpoint explicitly.
const stub = (phone: boolean) =>
  vi.stubGlobal("matchMedia", (query: string) => ({
    matches: phone && query.includes("max-width"),
    media: query,
    addEventListener: () => {},
    removeEventListener: () => {},
    addListener: () => {},
    removeListener: () => {},
    onchange: null,
    dispatchEvent: () => false,
  }));

afterAll(() => vi.unstubAllGlobals());

describe("SubmissionsPage - Test Suite", () => {
  beforeEach(() => {
    stub(false);
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
    vi.mocked(listSubmissions).mockResolvedValue(fixtureSubmissionsList as never);
  });

  describe("Page Navigation and Access", () => {
    it("renders without crashing on the submissions route", async () => {
      const { container } = renderWithProviders(<SubmissionsPage />, {
        initialPath: "/submissions",
      });
      await waitFor(() => expect(container.firstChild).toBeTruthy());
    });

    it("queries the submissions list on mount", async () => {
      renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
      await waitFor(() => expect(listSubmissions).toHaveBeenCalled());
    });
  });

  describe("Display", () => {
    it("renders the page title as an h1 at page-title size", async () => {
      renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
      const h = await screen.findByRole("heading", { level: 1, name: "Submissions" });
      expect(parseFloat(getComputedStyle(h).fontSize)).toBeGreaterThanOrEqual(20);
    });

    it("shows rows when submissions are returned", async () => {
      renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
      expect(
        await screen.findByText(/phish@example\.com/i, {}, { timeout: 5000 })
      ).toBeInTheDocument();
    });

    it("shows the second submission row from the fixture", async () => {
      renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
      expect(
        await screen.findByText(/benign\.example\.org/i, {}, { timeout: 5000 })
      ).toBeInTheDocument();
    });
  });

  describe("Management", () => {
    it("re-issues the submissions query when re-mounted", async () => {
      vi.mocked(listSubmissions).mockClear();
      renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
      await waitFor(() => expect(listSubmissions).toHaveBeenCalled());
    });
  });

  describe("Challenge dialog", () => {
    it("requires a proposed verdict and submits it with the reason", async () => {
      const user = userEvent.setup();
      vi.mocked(listSubmissions).mockResolvedValue({
        ...fixtureSubmissionsList,
        results: [
          { ...fixtureSubmissionsList.results[0], result: "SAFE", status: "DONE", is_challengeable: true },
          fixtureSubmissionsList.results[1],
        ],
      } as never);
      vi.mocked(challengeSubmission).mockResolvedValue({ detail: "ok" });

      renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });

      const challengeButton = await screen.findByRole("button", { name: /challenge/i });
      await user.click(challengeButton);

      const confirmButton = await screen.findByRole("button", { name: /confirm/i });
      expect(confirmButton).toBeDisabled();

      expect(screen.queryByRole("button", { name: "Safe" })).toBeNull(); // the verdict it already has
      const dangerousToggle = await screen.findByRole("button", { name: /dangerous/i });
      await user.click(dangerousToggle);

      expect(confirmButton).toBeDisabled(); // a verdict alone is not enough: the reason is required
      await user.type(screen.getByLabelText(/why is the verdict wrong/i), "short");
      expect(confirmButton).toBeDisabled();
      await user.type(screen.getByLabelText(/why is the verdict wrong/i), " but a real reason");
      expect(confirmButton).not.toBeDisabled();
      await user.click(confirmButton);

      await waitFor(() =>
        expect(challengeSubmission).toHaveBeenCalledWith(
          101,
          { proposed_result: "Dangerous", reason: "short but a real reason" },
        )
      );
    });
  });

  describe("Comments", () => {
    it("adds a comment from the submissions drawer", async () => {
      const user = userEvent.setup();
      renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });

      await screen.findByText(/phish@example\.com/i, {}, { timeout: 5000 });
      await user.click(screen.getByText(/phish@example\.com/i));
      await user.click(await screen.findByRole("tab", { name: /^Comments/ }));

      const textarea = await screen.findByPlaceholderText("Add a comment…");
      await user.type(textarea, "checking on this");
      await user.click(screen.getByRole("button", { name: "Add" }));

      await waitFor(() =>
        expect(addCaseComment).toHaveBeenCalledWith(101, "checking on this")
      );
    });
  });
});

describe("SubmissionsPage - detail drawer header", () => {
  beforeEach(() => stub(false));
  it("is sticky so Close stays reachable while the content scrolls", async () => {
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
    vi.mocked(listSubmissions).mockResolvedValue(fixtureSubmissionsList as never);
    const id = (fixtureSubmissionsList as { results: { id: number }[] }).results[0].id;
    renderWithProviders(<SubmissionsPage />, { initialPath: `/submissions?open=${id}` });
    const header = await screen.findByTestId("sheet-header");
    expect(getComputedStyle(header).position).toBe("sticky");
  });

  it("opened from a URL (no opener) focus lands inside the named dialog", async () => {
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
    vi.mocked(listSubmissions).mockResolvedValue(fixtureSubmissionsList as never);
    const id = (fixtureSubmissionsList as { results: { id: number }[] }).results[0].id;
    renderWithProviders(<SubmissionsPage />, { initialPath: `/submissions?open=${id}` });
    const dialog = await screen.findByRole("dialog", { name: new RegExp(`#${id}`) });
    await waitFor(() => expect(dialog.contains(document.activeElement)).toBe(true));
  });
});

describe("SubmissionsPage - phone layout", () => {
  const HASH = "a".repeat(64);
  beforeEach(() => {
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
    vi.mocked(listSubmissions).mockResolvedValue({
      ...fixtureSubmissionsList,
      results: [{ ...fixtureSubmissionsList.results[0], artifact: HASH }, fixtureSubmissionsList.results[1]],
    } as never);
  });
  it("renders a stacked list with ID link and verdict, no table, on a phone", async () => {
    stub(true);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    const link = await screen.findByRole("link", { name: "101" });
    expect(link).toHaveAttribute("href", "/submissions?open=101");
    expect(screen.getAllByRole("listitem").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText(/dangerous/i)).toBeInTheDocument();
    expect(screen.queryByRole("table")).toBeNull();
    const art = screen.getByTitle(HASH);
    expect(getComputedStyle(art).textOverflow).toBe("ellipsis");
    expect(getComputedStyle(art).whiteSpace).toBe("nowrap");
  });

  it("tapping an ID opens the drawer without filtering; reopens after close", async () => {
    stub(true);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    const link = await screen.findByRole("link", { name: "101" });
    await userEvent.click(link);
    await screen.findByTestId("sheet-header");
    expect(screen.getByPlaceholderText(/id, status, artifact/i)).toHaveValue("");
    await userEvent.click(screen.getAllByRole("button", { name: /close/i })[0]);
    await waitFor(() => expect(screen.queryByTestId("sheet-header")).toBeNull());
    expect(screen.getByPlaceholderText(/id, status, artifact/i)).toHaveValue("");
    expect(screen.getByRole("link", { name: "102" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("link", { name: "101" }));
    expect(await screen.findByTestId("sheet-header")).toBeInTheDocument();
  });

  it("closing a drawer opened from an ID link returns focus to that link", async () => {
    stub(true);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    const link = await screen.findByRole("link", { name: "101" });
    await userEvent.click(link);
    await screen.findByRole("dialog", { name: /#101/ });
    await userEvent.click(screen.getAllByRole("button", { name: /close/i })[0]);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await waitFor(() => expect(screen.getByRole("link", { name: "101" })).toHaveFocus());
  });

  it("keeps the table on desktop", async () => {
    stub(false);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    expect(await screen.findByRole("table")).toBeInTheDocument();
  });
});

describe("SubmissionsPage - filters, pager, header", () => {
  const many = (n: number) => ({
    ...fixtureSubmissionsList,
    count: n,
    results: Array.from({ length: n }, (_, i) => ({
      ...fixtureSubmissionsList.results[0],
      id: 1000 + i,
      artifact: `row-${i}@example.com`,
      is_challengeable: false,
    })),
  });
  beforeEach(() => {
    stub(false);
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
    // the server pages: answer with the slice that page and page_size ask for
    vi.mocked(listSubmissions).mockImplementation((async (p: { page?: number; page_size?: number }) => {
      const all = many(99);
      const size = p?.page_size ?? 10;
      const from = ((p?.page ?? 1) - 1) * size;
      return { ...all, results: all.results.slice(from, from + size) };
    }) as never);
  });
  const open = async () => {
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    return screen.findByRole("button", { name: /^filters/i });
  };

  it("collapses everything but search behind a Filters button", async () => {
    const btn = await open();
    expect(screen.getByPlaceholderText(/id, status, artifact/i)).toBeInTheDocument();
    expect(screen.queryByLabelText("Status")).toBeNull();
    await userEvent.click(btn);
    for (const l of ["Status", "Type", "Result", "From", "To", "Sort"]) {
      expect(await screen.findByLabelText(l)).toBeInTheDocument();
    }
  });

  it("counts active filters on the button; Reset appears and clears", async () => {
    const btn = await open();
    expect(screen.queryByRole("button", { name: /reset/i })).toBeNull();
    await userEvent.click(btn);
    await userEvent.click(await screen.findByLabelText("Type"));
    await userEvent.click(await screen.findByRole("option", { name: "MAIL" }));
    expect(screen.getByRole("button", { name: /^filters/i })).toHaveTextContent(/^Filters1$/);
    await userEvent.click(await screen.findByRole("button", { name: /reset/i }));
    await waitFor(() => expect(screen.queryByRole("button", { name: /reset/i })).toBeNull());
    expect(screen.getByRole("button", { name: /^filters/i })).toHaveTextContent(/^Filters$/);
  });

  it("pager sits below the table with 10/25/50 and x-y of N", async () => {
    await open();
    const table = await screen.findByRole("table");
    expect(screen.getByText("1–10 of 99")).toBeInTheDocument();
    const pager = screen.getByText("1–10 of 99").closest(".MuiTablePagination-root")!;
    expect(table.compareDocumentPosition(pager) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(table.contains(pager)).toBe(false);
    await userEvent.click(within(pager as HTMLElement).getByRole("combobox"));
    expect((await screen.findAllByRole("option")).map((o) => o.textContent)).toEqual(["10", "25", "50"]);
  });

  it("changing rows per page shows 25 rows on page 1", async () => {
    await open();
    await screen.findByRole("table");
    await userEvent.click(screen.getByRole("button", { name: /next page/i }));
    expect(await screen.findByText("11–20 of 99")).toBeInTheDocument();
    const pager = screen.getByText("11–20 of 99").closest(".MuiTablePagination-root") as HTMLElement;
    await userEvent.click(within(pager).getByRole("combobox"));
    await userEvent.click(await screen.findByRole("option", { name: "25" }));
    expect(await screen.findByText("1–25 of 99")).toBeInTheDocument();
    expect(screen.getAllByRole("row")).toHaveLength(26);
  });

  it("a filter change returns to page 1", async () => {
    const btn = await open();
    await screen.findByRole("table");
    await userEvent.click(screen.getByRole("button", { name: /next page/i }));
    expect(await screen.findByText("11–20 of 99")).toBeInTheDocument();
    await userEvent.click(btn);
    await userEvent.click(await screen.findByLabelText("Type"));
    await userEvent.click(await screen.findByRole("option", { name: "MAIL" }));
    expect(await screen.findByText(/^1–10 of/)).toBeInTheDocument();
  });

  it("sends the filters, the page and the page size to the server", async () => {
    const btn = await open();
    await screen.findByRole("table");
    expect(listSubmissions).toHaveBeenLastCalledWith(expect.objectContaining({ page: 1, page_size: 10, status: undefined }));
    await userEvent.click(screen.getByRole("button", { name: /next page/i }));
    await waitFor(() => expect(listSubmissions).toHaveBeenLastCalledWith(expect.objectContaining({ page: 2, page_size: 10 })));
    await userEvent.click(btn);
    await userEvent.click(await screen.findByLabelText("Type"));
    await userEvent.click(await screen.findByRole("option", { name: "MAIL" }));
    await userEvent.click(await screen.findByLabelText("Result"));
    await userEvent.click(await screen.findByRole("option", { name: "SAFE" }));
    await waitFor(() =>
      expect(listSubmissions).toHaveBeenLastCalledWith(
        expect.objectContaining({ page: 1, type: "MAIL", result: "SAFE" })));
    await userEvent.type(screen.getByLabelText("From"), "2026-03-01");
    await waitFor(() => expect(listSubmissions).toHaveBeenLastCalledWith(expect.objectContaining({ from_date: "2026-03-01" })));
  });

  it("rows past the first hundred are reachable", async () => {
    await open();
    await screen.findByRole("table");
    const pager = screen.getByText("1–10 of 99").closest(".MuiTablePagination-root") as HTMLElement;
    await userEvent.click(within(pager).getByRole("combobox"));
    await userEvent.click(await screen.findByRole("option", { name: "50" }));
    await userEvent.click(await screen.findByRole("button", { name: /next page/i }));
    expect(await screen.findByText("51–99 of 99")).toBeInTheDocument();
    await waitFor(() => expect(listSubmissions).toHaveBeenLastCalledWith(expect.objectContaining({ page: 2, page_size: 50 })));
    expect(await screen.findByText("row-98@example.com")).toBeInTheDocument(); // a row from the server's second page
    expect(screen.queryByText("row-0@example.com")).toBeNull();
  });

  it("a page that no longer exists falls back to page 1 instead of an error", async () => {
    await open();
    await screen.findByRole("table");
    await userEvent.click(screen.getByRole("button", { name: /next page/i }));
    expect(await screen.findByText("11–20 of 99")).toBeInTheDocument();
    // the list shrank under the user: the server now answers page 2 with 404
    vi.mocked(listSubmissions).mockImplementation((async (p: { page?: number }) => {
      if ((p?.page ?? 1) > 1) throw Object.assign(new Error("Invalid page."), { response: { status: 404 } });
      const all = many(5);
      return all;
    }) as never);
    await userEvent.click(screen.getByRole("button", { name: /next page/i }));
    expect(await screen.findByText("1–5 of 5")).toBeInTheDocument();
    expect(screen.queryByText(/failed to load/i)).toBeNull();
  });

  it("the Sort box follows a column header, and shows no date order when sorted by another column", async () => {
    const btn = await open();
    await screen.findByRole("table");
    await userEvent.click(btn);
    const box = await screen.findByRole("combobox", { name: /sort/i });
    const sortBy = async (name: RegExp) =>
      userEvent.click(within(screen.getByRole("columnheader", { name })).getByRole("button"));
    await sortBy(/^id$/i);
    expect(box).toHaveTextContent("ID (high → low)");
    await sortBy(/^id$/i);
    expect(box).toHaveTextContent("ID (low → high)");
    await sortBy(/^status$/i);
    expect(box).not.toHaveTextContent(/ID|Date/);
  });

  it("Artifact and Type are not sortable: the server cannot order by them", async () => {
    await open();
    await screen.findByRole("table");
    for (const name of ["Artifact", "Type"]) {
      const th = screen.getByRole("columnheader", { name });
      expect(th).not.toHaveAttribute("aria-sort");
      expect(within(th).queryByRole("button")).toBeNull();
    }
  });

  it("header chip says total, then match when searching; no avatar", async () => {
    await open();
    expect(await screen.findByText("99 total")).toBeInTheDocument();
    expect(document.querySelector(".MuiAvatar-root")).toBeNull();
    await userEvent.type(screen.getByPlaceholderText(/id, status, artifact/i), "row-1");
    expect(await screen.findByText(/^\d+ match$/)).toBeInTheDocument();
    expect(screen.queryByText(/^Search:/)).toBeNull();
  });
});

describe("SubmissionsPage - calmer rows", () => {
  const rowsWith = (over: object[]) => ({
    ...fixtureSubmissionsList,
    results: fixtureSubmissionsList.results.map((r, i) => ({ ...r, ...(over[i] ?? {}) })),
  });
  beforeEach(() => {
    stub(false);
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
  });

  it("omits the Challenge column when no row on the page is eligible", async () => {
    vi.mocked(listSubmissions).mockResolvedValue(fixtureSubmissionsList as never);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    await screen.findByRole("table");
    expect(screen.queryByRole("columnheader", { name: "Challenge" })).toBeNull();
    expect(screen.queryByText("Not available")).toBeNull();
  });

  it("marks the sorted column with aria-sort so a screen reader hears the order", async () => {
    vi.mocked(listSubmissions).mockResolvedValue(fixtureSubmissionsList as never);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    await screen.findByRole("table");
    const sorted = screen.getAllByRole("columnheader").filter((h) => h.getAttribute("aria-sort") === "descending");
    expect(sorted).toHaveLength(1);
  });

  it("shows the Challenge column and button when a row is eligible", async () => {
    vi.mocked(listSubmissions).mockResolvedValue(rowsWith([{ is_challengeable: true }]) as never);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    await screen.findByRole("table");
    expect(screen.getByRole("columnheader", { name: "Challenge" })).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Challenge" })).toHaveLength(1);
    expect(screen.queryByText("Not available")).toBeNull();
  });

  it("phone list offers Challenge for the eligible row only", async () => {
    stub(true);
    vi.mocked(listSubmissions).mockResolvedValue(rowsWith([{ is_challengeable: true }]) as never);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    await screen.findByRole("link", { name: "101" });
    const items = screen.getAllByRole("listitem");
    expect(within(items[0]).getByRole("button", { name: "Challenge" })).toBeInTheDocument();
    expect(within(items[1]).queryByRole("button", { name: "Challenge" })).toBeNull();
    await userEvent.click(within(items[0]).getByRole("button", { name: "Challenge" }));
    expect(await screen.findByRole("button", { name: /confirm/i })).toBeInTheDocument();
  });

  it("artifact is one ellipsised line with the full value in title", async () => {
    const HASH = "b".repeat(64);
    vi.mocked(listSubmissions).mockResolvedValue(rowsWith([{ artifact: HASH }]) as never);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    const el = await screen.findByTitle(HASH);
    expect(getComputedStyle(el).textOverflow).toBe("ellipsis");
    expect(getComputedStyle(el).whiteSpace).toBe("nowrap");
    expect(getComputedStyle(el).minWidth).toBe("0px");
    expect(screen.getAllByRole("button", { name: "Copy artifact" })[0]).toBeInTheDocument();
  });

  it("mutes DONE while the SAFE verdict keeps its colour", async () => {
    vi.mocked(listSubmissions).mockResolvedValue(rowsWith([{ result: "SAFE" }]) as never);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    await screen.findByRole("table");
    const done = screen.getByText("DONE").closest(".MuiChip-root")!;
    const safe = screen.getByText(/^safe$/i).closest(".MuiChip-root")!;
    expect(getComputedStyle(done).color).not.toBe(getComputedStyle(safe).color);
    expect(getComputedStyle(done).backgroundColor).toBe("rgba(0, 0, 0, 0)");
  });

  it("filter toggle controls the collapse by id", async () => {
    vi.mocked(listSubmissions).mockResolvedValue(fixtureSubmissionsList as never);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    const btn = await screen.findByRole("button", { name: /^filters/i });
    await userEvent.click(btn);
    const id = btn.getAttribute("aria-controls")!;
    expect(id).toBeTruthy();
    expect(document.getElementById(id)).toContainElement(await screen.findByLabelText("Status"));
  });

  it("filtered empty state offers Clear filters, which resets", async () => {
    vi.mocked(listSubmissions).mockResolvedValue(fixtureSubmissionsList as never);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    await screen.findByRole("table");
    vi.mocked(listSubmissions).mockImplementation(async (p) =>
      (p?.search ? { ...fixtureSubmissionsList, count: 0, results: [] } : fixtureSubmissionsList) as never);
    await userEvent.type(screen.getByPlaceholderText(/id, status, artifact/i), "zzzz");
    expect(await screen.findByText("No submissions match")).toBeInTheDocument();
    expect(screen.getByText("Try a different search or clear the filters.")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(await screen.findByRole("table")).toBeInTheDocument();
    expect(screen.getByPlaceholderText(/id, status, artifact/i)).toHaveValue("");
  });

  it("empty account shows No submissions yet with a Submit action", async () => {
    vi.mocked(listSubmissions).mockResolvedValue({ ...fixtureSubmissionsList, count: 0, results: [] } as never);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    expect(await screen.findByText("No submissions yet")).toBeInTheDocument();
    expect(screen.getByText("Submit a file, URL or indicators to see them here.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Submit" })).toBeInTheDocument();
  });
});

describe("SubmissionsPage - honest detail drawer", () => {
  const row = (tests_done: number, status = "DONE") => ({ ...fixtureSubmissionsList.results[0], tests_done, status });
  const AI = { score_ai: null, confidence_ai: null, classification_ai: "", category_ai: null };
  const report = (id: number) => ({
    id, cortex_job_id: null, type: "x", status: "Success", analyzer_name: `an${id}`, analyzer_id: `an${id}`,
    level: null, confidence: null, score: null, category: null, categories: [],
    report_summary: null, report_taxonomy: null, report_full: null,
    target: { kind: "mail", id: null, value: null }, created_at: "2026-05-17T10:00:00Z",
  });
  const open = async (tests_done: number, reports: unknown[], status = "DONE", ai: object | null = null) => {
    stub(false);
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
    vi.mocked(listSubmissions).mockResolvedValue({ ...fixtureSubmissionsList, results: [row(tests_done, status)] } as never);
    vi.mocked(getSubmissionDetails).mockResolvedValue({
      ...row(tests_done, status), analyzer_reports: reports,
      case_infos: {
        score: 0, confidence: 0, classification: "SAFE",
        ...(ai ?? { score_ai: 0, confidence_ai: 0, classification_ai: "SUSPICIOUS", category_ai: "Uncategorized" }),
      },
    } as never);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions?open=101" });
    await screen.findByText("Verdict");
  };
  // The analysis block lives under its tab since the drawer gained tabs.
  const showAnalysis = async () => userEvent.click(await screen.findByRole("tab", { name: /^Analysis/ }));

  it("labels sources, says no analyzers ran, shows the id once, drops the empty report block", async () => {
    await open(0, []);
    expect(await screen.findByText("AI classifier")).toBeInTheDocument();
    expect(screen.getByText("Verdict")).toBeInTheDocument();
    expect(screen.getByText("No analyzers ran for this submission.")).toBeInTheDocument();
    expect(screen.getAllByText("#101")).toHaveLength(1);
    // AI score and confidence both 0 read "Not classified" (design ruling), not the zero chips.
    expect(parseFloat(getComputedStyle(screen.getByText("Not classified")).fontSize)).toBeGreaterThanOrEqual(12);
    await showAnalysis();
    expect(screen.queryByRole("heading", { name: "Analysis" })).not.toBeInTheDocument();
  });

  it("with analyses there is no 'no analyzers' line and reports are counted", async () => {
    await open(3, [report(1), report(2)]);
    expect(screen.queryByText(/No analyzers ran/)).not.toBeInTheDocument();
    await showAnalysis();
    expect(screen.getByRole("heading", { level: 3, name: "Analysis" })).toBeInTheDocument();
    expect(screen.getByText("2 reports")).toBeInTheDocument();
  });

  it("DONE with 0 tests but reports present: no 'no analyzers' line", async () => {
    await open(0, [report(1), report(2)]);
    expect(screen.queryByText(/No analyzers ran/)).not.toBeInTheDocument();
    await showAnalysis();
    expect(screen.getByRole("heading", { level: 3, name: "Analysis" })).toBeInTheDocument();
    expect(screen.getByText("2 reports")).toBeInTheDocument();
  });

  it("keeps the 0-reports block when tests ran", async () => {
    await open(3, []);
    expect(screen.queryByText(/No analyzers ran/)).not.toBeInTheDocument();
    await showAnalysis();
    expect(screen.getByRole("heading", { level: 3, name: "Analysis" })).toBeInTheDocument();
    expect(screen.getByText("0 reports")).toBeInTheDocument();
  });

  it.each(["NEW", "IN_PROGRESS", "FAILED"])("%s with 0 tests: no 'no analyzers' line, block kept", async (st) => {
    await open(0, [], st);
    expect(screen.queryByText(/No analyzers ran/)).not.toBeInTheDocument();
    await showAnalysis();
    expect(await screen.findByText("No analysis reports yet.")).toBeInTheDocument();
  });

  it("DONE with 0 tests shows the line while details are pending", async () => {
    stub(false);
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
    vi.mocked(listSubmissions).mockResolvedValue({ ...fixtureSubmissionsList, results: [row(0)] } as never);
    vi.mocked(getSubmissionDetails).mockReturnValue(new Promise(() => {}));
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions?open=101" });
    expect(await screen.findByText("No analyzers ran for this submission.")).toBeInTheDocument();
  });

  it("DONE with 0 tests shows the line when details fail", async () => {
    stub(false);
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
    vi.mocked(listSubmissions).mockResolvedValue({ ...fixtureSubmissionsList, results: [row(0)] } as never);
    vi.mocked(getSubmissionDetails).mockRejectedValue(new Error("boom"));
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions?open=101" });
    expect(await screen.findByText("No analyzers ran for this submission.")).toBeInTheDocument();
    await showAnalysis();
    expect(await screen.findByText("Could not load analysis details.")).toBeInTheDocument();
  });

  it("hides the AI caption with no AI data; shows it with only score_ai", async () => {
    await open(3, [], "DONE", AI);
    expect(screen.queryByText("AI classifier")).not.toBeInTheDocument();
  });
  it("shows the AI caption and chip with only score_ai", async () => {
    await open(3, [], "DONE", { ...AI, score_ai: 7 });
    expect(screen.getByText("AI classifier")).toBeInTheDocument();
    expect(screen.getByText("Score 7")).toBeInTheDocument();
    expect(parseFloat(getComputedStyle(screen.getByText("Score 7")).fontSize)).toBeGreaterThanOrEqual(12);
  });
});

function Probe() {
  const nav = useNavigate();
  const loc = useLocation();
  const type = useNavigationType();
  return (
    <div>
      <span data-testid="loc">{loc.pathname + loc.search}</span>
      <span data-testid="navtype">{type}</span>
      <button onClick={() => nav("/submissions")}>probe-back</button>
    </div>
  );
}
const withProbe = () => <><SubmissionsPage /><Probe /></>;

describe("SubmissionsPage - header count honesty", () => {
  const list = (count: number, n = 100) => ({
    ...fixtureSubmissionsList,
    count,
    results: Array.from({ length: n }, (_, i) => ({
      ...fixtureSubmissionsList.results[0], id: 1000 + i, artifact: `row-${i}@example.com`, is_challengeable: false,
    })),
  });
  beforeEach(() => {
    stub(false);
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
    vi.mocked(listSubmissions).mockResolvedValue(list(340) as never);
  });

  it("uses the server count next to the loaded chip", async () => {
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    expect(await screen.findByText("340 total")).toBeInTheDocument();
    expect(screen.queryByText(/^Loaded/)).toBeNull();
  });

  it("search reports the server count as match", async () => {
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    await screen.findByText("340 total");
    await userEvent.type(screen.getByPlaceholderText(/id, status, artifact/i), "row");
    expect(await screen.findByText("340 match")).toBeInTheDocument();
  });

  // The page stays up while a search loads: the search box keeps focus and no count is labelled match.
  it("while a new search loads, the search box keeps focus and no count is shown as match", async () => {
    vi.mocked(listSubmissions).mockImplementation(((p: { search?: string }) =>
      p.search ? new Promise(() => {}) : Promise.resolve(list(340))) as never);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    await screen.findByText("340 total");
    const box = screen.getByPlaceholderText(/id, status, artifact/i);
    await userEvent.type(box, "row");
    await waitFor(() => expect(screen.queryByText("340 total")).toBeNull()); // the new search is under way
    expect(screen.queryByRole("progressbar")).toBeNull();
    expect(screen.getByPlaceholderText(/id, status, artifact/i)).toBe(box);
    expect(box).toHaveFocus();
    expect(screen.queryByText(/match/)).toBeNull();
  });

  it("a filter says match with the server count", async () => {
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    await userEvent.click(await screen.findByRole("button", { name: /^filters/i }));
    await userEvent.click(await screen.findByLabelText("Type"));
    await userEvent.click(await screen.findByRole("option", { name: "MAIL" }));
    expect(await screen.findByText("340 match")).toBeInTheDocument();
  });

  it("changing only the sort keeps total", async () => {
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    await userEvent.click(await screen.findByRole("button", { name: /^filters/i }));
    await userEvent.click(await screen.findByLabelText("Sort"));
    await userEvent.click(await screen.findByRole("option", { name: "ID (high → low)" }));
    expect(screen.getByText("340 total")).toBeInTheDocument();
    expect(screen.queryByText(/match/)).toBeNull();
  });

  it("hides the pager when empty, shows it with rows", async () => {
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    await screen.findByRole("table");
    expect(document.querySelector(".MuiTablePagination-root")).not.toBeNull();
  });

  it("no pager under the empty state", async () => {
    vi.mocked(listSubmissions).mockResolvedValue({ ...fixtureSubmissionsList, count: 0, results: [] } as never);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions" });
    await screen.findByText("No submissions yet");
    expect(document.querySelector(".MuiTablePagination-root")).toBeNull();
  });
});

describe("SubmissionsPage - drawer and history", () => {
  beforeEach(() => {
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
    vi.mocked(listSubmissions).mockResolvedValue(fixtureSubmissionsList as never);
  });

  it("the phone ID link replaces the history entry", async () => {
    stub(true);
    renderWithProviders(withProbe(), { initialPath: "/submissions" });
    await userEvent.click(await screen.findByRole("link", { name: "101" }));
    await screen.findByTestId("sheet-header");
    expect(screen.getByTestId("navtype")).toHaveTextContent("REPLACE");
  });

  it("the URL losing ?open= (Back) closes the drawer", async () => {
    stub(false);
    renderWithProviders(withProbe(), { initialPath: "/submissions?open=101" });
    await screen.findByTestId("sheet-header");
    screen.getByText("probe-back").click(); // behind the modal, so not reachable by role
    await waitFor(() => expect(screen.queryByTestId("sheet-header")).toBeNull());
  });

  it("desktop row click still opens and closes the drawer", async () => {
    stub(false);
    renderWithProviders(withProbe(), { initialPath: "/submissions" });
    await userEvent.click(await screen.findByRole("button", { name: "101" }));
    await screen.findByTestId("sheet-header");
    expect(screen.getByTestId("loc")).toHaveTextContent("/submissions");
    await userEvent.click(screen.getAllByRole("button", { name: /close/i })[0]);
    await waitFor(() => expect(screen.queryByTestId("sheet-header")).toBeNull());
  });
});

describe("SubmissionsPage - drawer neighbours and challenge", () => {
  const three = (over: object[] = []) => ({
    ...fixtureSubmissionsList,
    results: [101, 102, 103].map((id, i) => ({
      ...fixtureSubmissionsList.results[0], id, artifact: `row-${id}@example.com`, is_challengeable: false, is_challenged: false, ...(over[i] ?? {}),
    })),
  });
  beforeEach(() => {
    stub(false);
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
    vi.mocked(getSubmissionDetails).mockReturnValue(new Promise(() => {}));
  });

  it("the middle row has both neighbours; Next and Previous move with ?open= and replace", async () => {
    vi.mocked(listSubmissions).mockResolvedValue(three() as never);
    renderWithProviders(withProbe(), { initialPath: "/submissions?open=102" });
    const header = await screen.findByTestId("sheet-header");
    expect(within(header).getByRole("heading", { level: 2, name: "#102" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Previous submission" })).toBeEnabled();
    await userEvent.click(screen.getByRole("button", { name: "Next submission" }));
    await waitFor(() => expect(screen.getByTestId("loc")).toHaveTextContent("/submissions?open=103"));
    expect(screen.getByTestId("navtype")).toHaveTextContent("REPLACE");
    expect(await within(screen.getByTestId("sheet-header")).findByRole("heading", { level: 2, name: "#103" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Next submission" })).toBeDisabled();
    expect(screen.getByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
  });

  it("the Challenge menu item shows only for an eligible row and opens the challenge dialog", async () => {
    vi.mocked(listSubmissions).mockResolvedValue(three([{}, { is_challengeable: true }]) as never);
    const { unmount } = renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions?open=101" });
    await userEvent.click(await screen.findByRole("button", { name: "More actions" }));
    expect(screen.queryByRole("menuitem", { name: "Challenge" })).toBeNull();
    unmount();
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions?open=102" });
    await userEvent.click(await screen.findByRole("button", { name: "More actions" }));
    await userEvent.click(screen.getByRole("menuitem", { name: "Challenge" }));
    expect(await screen.findByRole("dialog", { name: /challenge/i })).toBeInTheDocument();
  });

  const prevNext = () => [screen.getByRole("button", { name: "Previous submission" }), screen.getByRole("button", { name: "Next submission" })];

  it("a row that is not on the page has no neighbours: both buttons disabled", async () => {
    // The server's page 1 holds ids 100-109: id 150 is on a later page.
    const many = Array.from({ length: 10 }, (_, i) => ({ ...fixtureSubmissionsList.results[0], id: 100 + i, artifact: `row-${i}@example.com`, is_challengeable: false }));
    vi.mocked(listSubmissions).mockResolvedValue({ ...fixtureSubmissionsList, count: 100, results: many } as never);
    vi.mocked(getSubmissionDetails).mockResolvedValue({ ...many[0], id: 150, analyzer_reports: [] } as never);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions?open=150" });
    await screen.findByTestId("sheet-header");
    expect(prevNext().map((b) => (b as HTMLButtonElement).disabled)).toEqual([true, true]);
  });

  it("a deep-linked case from another page fills the drawer from its details and offers only the other verdict", async () => {
    const page1 = [{ ...fixtureSubmissionsList.results[0], id: 100, is_challengeable: false }];
    vi.mocked(listSubmissions).mockResolvedValue({ ...fixtureSubmissionsList, count: 50, results: page1 } as never);
    vi.mocked(getSubmissionDetails).mockResolvedValue({
      ...page1[0], id: 150, artifact: "from-another-page@example.com", result: "SAFE", status: "DONE",
      is_challengeable: true, is_challenged: false, analyzer_reports: [],
    } as never);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions?open=150" });
    await screen.findByTestId("sheet-header");
    expect(await screen.findByText("from-another-page@example.com")).toBeInTheDocument();
    await userEvent.click(await screen.findByRole("button", { name: "More actions" }));
    await userEvent.click(screen.getByRole("menuitem", { name: "Challenge" }));
    await screen.findByRole("dialog", { name: /challenge/i });
    expect(screen.queryByRole("button", { name: "Safe" })).toBeNull(); // the verdict it already has
    expect(screen.getByRole("button", { name: /dangerous/i })).toBeInTheDocument();
  });

  it("first row: Previous disabled, Next goes to the second; last row: Next disabled", async () => {
    vi.mocked(listSubmissions).mockResolvedValue(three() as never);
    const { unmount } = renderWithProviders(withProbe(), { initialPath: "/submissions?open=101" });
    await screen.findByTestId("sheet-header");
    expect(prevNext().map((b) => (b as HTMLButtonElement).disabled)).toEqual([true, false]);
    await userEvent.click(screen.getByRole("button", { name: "Next submission" }));
    await waitFor(() => expect(screen.getByTestId("loc")).toHaveTextContent("open=102"));
    await userEvent.click(screen.getByRole("button", { name: "Previous submission" }));
    await waitFor(() => expect(screen.getByTestId("loc")).toHaveTextContent("open=101"));
    unmount();
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions?open=103" });
    await screen.findByTestId("sheet-header");
    expect(prevNext().map((b) => (b as HTMLButtonElement).disabled)).toEqual([false, true]);
  });

  it("after Next the new submission opens on Overview with analysis groups at their defaults", async () => {
    const rep = (id: number, value: string) => ({
      id, cortex_job_id: null, type: "x", status: "Success", analyzer_name: `an${id}`, analyzer_id: `an${id}`,
      level: null, confidence: null, score: 1, category: null, categories: [],
      report_summary: null, report_taxonomy: null, report_full: null,
      target: { kind: "DOMAIN", id: null, value }, created_at: "2026-05-17T10:00:00Z",
    });
    vi.mocked(listSubmissions).mockResolvedValue(three() as never);
    vi.mocked(getSubmissionDetails).mockImplementation((async (id: number) => ({
      ...fixtureSubmissionsList.results[0], id, analyzer_reports: [rep(id * 10, "a.example"), rep(id * 10 + 1, "b.example")],
      case_infos: { score: 1, confidence: 1, classification: "SAFE", score_ai: 0, confidence_ai: 0, classification_ai: "SAFE", category_ai: "x" },
    })) as never);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions?open=102" });
    await userEvent.click(await screen.findByRole("tab", { name: /^Analysis/ }));
    const groupBtn = async () => (await screen.findAllByRole("button", { expanded: false })).find((b) => /b\.example/.test(b.textContent ?? ""))!;
    await userEvent.click(await groupBtn());
    expect(screen.getAllByRole("button", { expanded: true }).some((b) => /b\.example/.test(b.textContent ?? ""))).toBe(true);
    await userEvent.click(screen.getByRole("button", { name: "Next submission" }));
    await waitFor(() => expect(screen.getByRole("heading", { level: 2, name: "#103" })).toBeInTheDocument());
    expect(screen.getByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
    await userEvent.click(await screen.findByRole("tab", { name: /^Analysis/ }));
    expect((await groupBtn())).toBeInTheDocument(); // b.example is collapsed again
  });
});

describe("SubmissionsPage - drawer and list", () => {
  const first = (fixtureSubmissionsList as { results: { id: number; artifact: string }[] }).results[0];
  const list = (status: string) => ({ ...fixtureSubmissionsList, results: [{ ...first, status }] });
  const search = () => screen.getByPlaceholderText<HTMLInputElement>(/id, status, artifact/i);
  beforeEach(() => {
    vi.clearAllMocks();
    stub(false);
    vi.mocked(getMe).mockResolvedValue(fixtureMe);
    vi.mocked(listSubmissions).mockResolvedValue(list("DONE") as never);
    vi.mocked(getSubmissionDetails).mockResolvedValue({ ...first, analyzer_reports: [], case_infos: {} } as never);
  });

  it("closing the drawer keeps what was typed over ?q=", async () => {
    const user = userEvent.setup();
    renderWithProviders(<SubmissionsPage />, { initialPath: `/submissions?q=abc&open=${first.id}` });
    await screen.findByPlaceholderText(/id, status, artifact/i);
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(search(), { target: { value: "xyz" } });
    await user.click(within(dialog).getByRole("button", { name: /^close/i }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    await waitFor(() => expect(search()).toHaveValue("xyz"));
  });

  it("reloads the open drawer when its row changes status", async () => {
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    vi.mocked(listSubmissions).mockResolvedValue(list("IN_PROGRESS") as never);
    renderWithProviders(<SubmissionsPage />, { initialPath: "/submissions", queryClient });
    fireEvent.click((await screen.findByText(first.artifact)).closest("tr")!);
    await waitFor(() => expect(getSubmissionDetails).toHaveBeenCalledTimes(1));
    vi.mocked(listSubmissions).mockResolvedValue(list("DONE") as never);
    await queryClient.invalidateQueries({ queryKey: ["submissions"] });
    await waitFor(() => expect(getSubmissionDetails).toHaveBeenCalledTimes(2));
  });
});
