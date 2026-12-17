import { describe, expect, it, vi, beforeEach } from "vitest";
import { renderHook, waitFor, act } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { SnackbarProvider } from "notistack";
import type { ReactNode } from "react";

vi.mock("@/api/client", () => ({ api: { get: vi.fn(), post: vi.fn(), put: vi.fn() } }));

import { api } from "@/api/client";
import * as calls from "../api";
import { useSave, useWorkflows } from "../hooks";

function setup() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={qc}>
      <SnackbarProvider>{children}</SnackbarProvider>
    </QueryClientProvider>
  );
  return { qc, wrapper };
}

const axiosError = (status: number, data: unknown) => ({ isAxiosError: true, response: { status, data } });
const definition = { blocks: {}, links: [] };

describe("asConflict", () => {
  it("reads who changed the draft from a 409", () => {
    const got = calls.asConflict(axiosError(409, { detail: "moved", changed_by: "bo", changed_at: "t", revision: 4 }));
    expect(got).toBeInstanceOf(calls.Conflict);
    expect(got).toMatchObject({ changedBy: "bo", changedAt: "t", revision: 4 });
  });

  it("is null for anything else", () => {
    expect(calls.asConflict(axiosError(400, {}))).toBeNull();
    expect(calls.asConflict(new Error("x"))).toBeNull();
    expect(calls.asConflict(null)).toBeNull();
  });
});

describe("workflows data layer", () => {
  beforeEach(() => vi.clearAllMocks());

  it("lists under the workflows key", async () => {
    vi.mocked(api.get).mockResolvedValue({ data: { mode: "off", workflows: [] } });
    const { qc, wrapper } = setup();
    renderHook(() => useWorkflows(), { wrapper });
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/workflows/"));
    expect(qc.getQueryCache().find({ queryKey: ["workflows"] })).toBeDefined();
  });

  it("sends the revision and refreshes the lists after a save", async () => {
    vi.mocked(api.put).mockResolvedValue({ data: { revision: 3, problems: [] } });
    const { qc, wrapper } = setup();
    const spy = vi.spyOn(qc, "invalidateQueries");
    const { result } = renderHook(() => useSave(), { wrapper });
    await act(() => result.current.mutateAsync({ id: 5, definition, revision: 2 }));
    expect(api.put).toHaveBeenCalledWith("/workflows/5/draft/", { definition, revision: 2 });
    expect(spy).toHaveBeenCalledWith({ queryKey: ["workflows"] });
  });

  it("leaves the cache alone on a 409 and hands the original error on", async () => {
    const failure = axiosError(409, { detail: "moved", changed_by: "bo", changed_at: "t", revision: 4 });
    vi.mocked(api.put).mockRejectedValue(failure);
    const { qc, wrapper } = setup();
    const spy = vi.spyOn(qc, "invalidateQueries");
    const { result } = renderHook(() => useSave(), { wrapper });
    await act(async () => { await expect(result.current.mutateAsync({ id: 5, definition, revision: 2 })).rejects.toBe(failure); });
    expect(spy).not.toHaveBeenCalled();
  });
});
