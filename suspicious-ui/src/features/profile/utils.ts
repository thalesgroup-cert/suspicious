export function initials(first?: string, last?: string) {
  const f = (first ?? "").trim()[0] ?? "";
  const l = (last ?? "").trim()[0] ?? "";
  return (f + l).toUpperCase() || "U";
}

export function apiErrorText(err: unknown) {
  const e = err as any;
  const data = e?.response?.data;
  const msg =
    e?.message || data?.detail || data?.error ||
    (typeof data === "string" ? data : null) || "Request failed";
  const status = e?.response?.status;
  return status ? `${status}: ${msg}` : String(msg);
}
