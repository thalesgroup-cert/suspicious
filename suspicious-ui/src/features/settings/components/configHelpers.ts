export function dottedGet(obj: Record<string, unknown>, key: string): unknown {
  return key.split(".").reduce<unknown>(
    (node, part) =>
      node && typeof node === "object" ? (node as Record<string, unknown>)[part] : undefined,
    obj,
  );
}

export function dottedSet(obj: Record<string, unknown>, key: string, value: unknown) {
  const parts = key.split(".");
  let node = obj;
  for (const part of parts.slice(0, -1)) {
    node[part] = (node[part] as Record<string, unknown>) ?? {};
    node = node[part] as Record<string, unknown>;
  }
  node[parts[parts.length - 1]] = value;
}

export function stripUnchangedSecrets(
  cfg: Record<string, unknown>,
  secretKeys: string[],
): Record<string, unknown> {
  const out = structuredClone(cfg);
  for (const key of secretKeys) {
    const current = dottedGet(out, key);
    if (current === "" || current === "********" || current == null) {
      const parts = key.split(".");
      let node: Record<string, unknown> | undefined = out;
      for (const part of parts.slice(0, -1)) {
        node = node?.[part] as Record<string, unknown> | undefined;
        if (!node) break;
      }
      if (node) delete node[parts[parts.length - 1]];
    }
  }
  return out;
}

const isSection = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** What a save sends: only the fields that differ from what was loaded, so a form left open cannot put old values back. */
export function changedOnly(draft: Record<string, unknown>, loaded: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(draft)) {
    const before = loaded[key];
    if (isSection(value) && isSection(before)) {
      const inner = changedOnly(value, before);
      if (Object.keys(inner).length) out[key] = inner;
    } else if (JSON.stringify(value) !== JSON.stringify(before)) {
      out[key] = value;
    }
  }
  return out;
}
