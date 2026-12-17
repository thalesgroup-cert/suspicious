import * as React from "react";

import type { Definition } from "./model";

/**
 * The definition being edited, kept locally: the server's draft is read once, when the editor opens.
 * `dirty` is true while the local definition differs from the last one saved.
 */
export function useDraft(server: { draft: Definition | null; revision: number }) {
  const first = server.draft ?? { blocks: {}, links: [] };
  const [state, setState] = React.useState({ definition: first, revision: server.revision, saved: JSON.stringify(first) });

  const edit = React.useCallback(
    (change: (d: Definition) => Definition) => setState((s) => ({ ...s, definition: change(s.definition) })),
    [],
  );
  /** Replace the definition and revision, as saved (loading the server's version), or unsaved (loading a version). */
  const reset = React.useCallback(
    (definition: Definition, revision: number, saved = true) =>
      setState((s) => ({ definition, revision, saved: saved ? JSON.stringify(definition) : s.saved })),
    [],
  );
  /** The current definition was saved as this revision. */
  const markSaved = React.useCallback(
    (revision: number) => setState((s) => ({ ...s, revision, saved: JSON.stringify(s.definition) })),
    [],
  );
  /** Keep the local definition and take the server's revision: the next save overwrites on purpose. */
  const rebase = React.useCallback((revision: number) => setState((s) => ({ ...s, revision })), []);

  return {
    definition: state.definition,
    revision: state.revision,
    dirty: JSON.stringify(state.definition) !== state.saved,
    edit,
    reset,
    markSaved,
    rebase,
  };
}
