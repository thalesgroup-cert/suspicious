# workflows

A graph of checks and decisions that reads a mail and gives a verdict, run in compare mode beside today's analysis.
It writes only the `workflows_*` tables.

Documentation: [docs/components/backend/workflows.md](../../../docs/components/backend/workflows.md).

| File | Holds |
|---|---|
| `graph.py` | Definition shape, validation, which block runs next |
| `material.py` | What the checks read, from a case or a mail file |
| `checks.py` | The check blocks |
| `facts.py` | Facts, points and group caps |
| `scoring.py` | The verdict table |
| `runner.py` | One walk through a workflow |
| `compare.py` | Compare mode: start, run, sweep |
| `measure.py` | Counts on labelled mails (`manage.py workflow_compare`) |
| `starter/` | The shipped mail workflow |
