import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import { FindingsSection } from "../FindingsSection";
import { getFindings, setFindingReview, type Finding } from "@/features/investigation/api";

vi.mock("@/features/investigation/api", () => ({ getFindings: vi.fn(), setFindingReview: vi.fn() }));

const finding = (over: Partial<Finding>): Finding =>
  ({ id: 1, kind: "url", value: "http://login.example.com/x", places: ["link", "qr"], decision: "analyze", reason: "", real: null, ...over });

function setup(rows: Finding[], canEdit = true) {
  vi.mocked(getFindings).mockResolvedValue(rows);
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <FindingsSection caseId={7} canEdit={canEdit} />
    </QueryClientProvider>,
  );
}

describe("FindingsSection", () => {
  beforeEach(() => vi.mocked(setFindingReview).mockReset().mockResolvedValue());

  it("is absent when nothing was found", async () => {
    const { container } = setup([]);
    await waitFor(() => expect(getFindings).toHaveBeenCalledWith(7));
    expect(container).toBeEmptyDOMElement();
  });

  it("groups values, folds rejected ones and never links them", async () => {
    setup([
      finding({ real: true }),
      finding({ id: 2, kind: "md5", value: "9e107d9d", places: ["text"], decision: "rejected", reason: "inside a URL" }),
    ]);
    expect(await screen.findByText("1 of 2 judged")).toBeInTheDocument();
    expect(screen.getByText("For analysis")).toBeInTheDocument();
    expect(screen.getByText("Rejected (1)")).toBeInTheDocument();
    expect(screen.getByText("Link, QR code")).toBeInTheDocument();
    expect(screen.queryByRole("link")).toBeNull();
  });

  it("marks a value, and a second press on the same answer clears it", async () => {
    setup([finding({}), finding({ id: 2, value: "http://other.example.com/", real: false })]);
    await userEvent.click(await screen.findByRole("button", { name: "Real: http://login.example.com/x" }));
    await waitFor(() => expect(setFindingReview).toHaveBeenCalledWith(7, 1, true));
    await userEvent.click(screen.getByRole("button", { name: "Not real: http://other.example.com/" }));
    await waitFor(() => expect(setFindingReview).toHaveBeenCalledWith(7, 2, null));
  });

  it("shows the marks without buttons to a reader", async () => {
    setup([finding({ real: false })], false);
    expect(await screen.findByText("Marked not real")).toBeInTheDocument();
    expect(screen.queryByRole("button")).toBeNull();
  });
});
