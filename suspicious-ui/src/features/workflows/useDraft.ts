import * as React from "react";

import type { Definition } from "./model";

const KEPT = 100; // steps that can be undone
const TYPING_MS = 1000;

type State = { definition: Definition; revision: number; saved: string; past: Definition[]; future: Definition[] };

/**
 * The definition being edited, kept locally: the server's draft is read once, when the editor opens.
 * `dirty` is true while the local definition differs from the last one saved.
 * Every edit is a step that `undo` takes back and `redo` puts again; loading the server's version forgets them.
 */
export function useDraft(server: { draft: Definition | null; revision: number }) {
  const first = server.draft ?? { blocks: {}, links: [] };
  const [state, setState] = React.useState<State>({
    definition: first, revision: server.revision, saved: JSON.stringify(first), past: [], future: [],
  });

  // the field being typed in: its edits made within a second of each other are one step
  const typing = React.useRef<{ group: string; at: number } | null>(null);
  const edit = React.useCallback(
    (change: (d: Definition) => Definition, group?: string) => {
      const now = Date.now();
      const merge = !!group && typing.current?.group === group && now - typing.current.at < TYPING_MS;
      typing.current = group ? { group, at: now } : null;
      setState((s) => {
        const next = change(s.definition);
        if (next === s.definition) return s;
        if (merge) return { ...s, definition: next };
        return { ...s, definition: next, past: [...s.past, s.definition].slice(-KEPT), future: [] };
      });
    },
    [],
  );
  const undo = React.useCallback(
    () => { typing.current = null; setState((s) => (s.past.length === 0 ? s : {
      ...s, definition: s.past[s.past.length - 1], past: s.past.slice(0, -1), future: [s.definition, ...s.future],
    })); },
    [],
  );
  const redo = React.useCallback(
    () => { typing.current = null; setState((s) => (s.future.length === 0 ? s : {
      ...s, definition: s.future[0], past: [...s.past, s.definition].slice(-KEPT), future: s.future.slice(1),
    })); },
    [],
  );
  /** Replace the definition and revision, as saved (loading the server's version), or unsaved (loading a version). */
  const reset = React.useCallback(
    (definition: Definition, revision: number, saved = true) =>
      setState((s) => ({ definition, revision, saved: saved ? JSON.stringify(definition) : s.saved, past: [], future: [] })),
    [],
  );
  /** `sent` was saved as this revision: anything edited since stays unsaved. */
  const markSaved = React.useCallback(
    (revision: number, sent: Definition) => setState((s) => ({ ...s, revision, saved: JSON.stringify(sent) })),
    [],
  );
  /** Keep the local definition and take the server's revision: it counts as unsaved, so the next save overwrites on purpose. */
  const rebase = React.useCallback((revision: number) => setState((s) => ({ ...s, revision, saved: "" })), []);

  return {
    definition: state.definition,
    revision: state.revision,
    dirty: JSON.stringify(state.definition) !== state.saved,
    canUndo: state.past.length > 0,
    canRedo: state.future.length > 0,
    edit,
    undo,
    redo,
    reset,
    markSaved,
    rebase,
  };
}
