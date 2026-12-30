# Analysis Options Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** CERT and Admin users change the analysis options on the Settings page, with a default, a reset and a history per option.

**Architecture:** `settings/options.py` holds the list of options and their validation. One API reads, saves and resets them as `RuntimeConfig` rows under the exact dotted key, which `get_config` already reads first. One Settings section renders the list it gets from the API.

**Tech Stack:** Django 6, DRF, React 19, MUI v9, TanStack Query v5, Vitest.

**Spec:** [docs/specs/2026-12-25-analysis-settings-design.md](../specs/2026-12-25-analysis-settings-design.md)

## Global Constraints

- Permission on every endpoint: `IsAuthenticated, IsAdminOrCERT`.
- The 17 keys, limits and code defaults are those of the spec table, verbatim.
- No change to how any consumer reads these keys, and `seed_config` is not touched.
- UI strings use American spelling.
- Backend tests: `ww test backend --raw <labels>` from `Suspicious/Suspicious`; remove a stray `gunicorn.conf.py` afterwards. Frontend: `pnpm test`, `pnpm lint`, `pnpm build` from `suspicious-ui` (run `pnpm install` once in the worktree).
- Commit subjects at most 72 characters, Conventional Commits, no trailers.

## Review Focus

1. A stored value of the wrong type (written in Django admin, or a partial `reuse_hours` in an old `settings.json`): the page must still load. Test in Task 2.
2. `true` sent where a number is expected, or `NaN`/`Infinity`: refused. Test in Task 1.
3. A list typed with blank lines, spaces, leading dots or capitals: cleaned, not refused. Test in Task 1.
4. A save refused by the server: the typed value stays in the field with the server's message. Test in Task 3.
5. Saving one option while another is being edited: the other draft is kept. Test in Task 3.

---

### Task 1: The list of options

**Files:**
- Create: `Suspicious/Suspicious/settings/options.py`
- Test: `Suspicious/Suspicious/settings/tests/test_options.py`

**Interfaces:**
- Produces: `Option` (frozen dataclass: `key: str, group: str, label: str, help: str, kind: str, default: Any, minimum: float | None = None, maximum: float | None = None, choices: tuple[str, ...] = (), confirm: tuple[str, ...] = ()`), `OPTIONS: dict[str, Option]` in page order, `clean(option: Option, value: Any) -> Any` (raises `ValueError` with a message a user can read), `default_of(option: Option) -> Any`.
- `kind` is one of `bool`, `int`, `number`, `choice`, `list`, `numbers`, `hours`.
- `group` is one of `URL analysis`, `Analysis volume`, `Re-checks`, `Mail trust and detection`.

- [ ] **Step 1: Write the failing tests**

```python
def test_the_options_are_the_ones_of_the_design(self):
    self.assertEqual(len(OPTIONS), 17)
    self.assertEqual(OPTIONS["scoring.recheck_mode"].confirm, ("enforce",))
    self.assertEqual(OPTIONS["scoring.ai_recovery_mode"].confirm, ("on",))

def test_refused_values(self):
    for key, value in [
        ("url_analysis.enabled", "true"), ("url_analysis.max_per_domain", True),
        ("url_analysis.max_per_domain", 0), ("url_analysis.max_per_domain", 101),
        ("url_analysis.max_per_domain", 2.5), ("scoring.ai_recovery_days", float("nan")),
        ("scoring.ai_recovery_days", float("inf")), ("scoring.recheck_mode", "on"),
        ("scoring.recheck_stages_hours", []), ("scoring.recheck_stages_hours", [1, 2, 3, 4, 5, 6]),
        ("scoring.recheck_stages_hours", [0]), ("analysis.reuse_hours", {"url": 8761}),
        ("analysis.reuse_hours", {"file": 1}), ("url_analysis.suspicious_tlds", "zip"),
        ("url_analysis.suspicious_tlds", ["two words"]),
    ]:
        with self.subTest(key=key, value=value), self.assertRaises(ValueError):
            clean(OPTIONS[key], value)

def test_a_typed_list_is_cleaned(self):
    self.assertEqual(clean(OPTIONS["url_analysis.suspicious_tlds"], [" .ZIP ", "", "mov", "zip"]), ["zip", "mov"])

def test_missing_reuse_types_are_zero(self):
    self.assertEqual(clean(OPTIONS["analysis.reuse_hours"], {"url": 24}),
                     {"url": 24, "domain": 0, "ip": 0, "hash": 0})

def test_default_follows_the_settings_file_then_the_code(self):
    with mock.patch("settings.options.settings_get", lambda key, default=None: default):
        self.assertIs(default_of(OPTIONS["url_analysis.enabled"]), False)
    with mock.patch("settings.options.settings_get", lambda key, default=None: True):
        self.assertIs(default_of(OPTIONS["url_analysis.enabled"]), True)
```

- [ ] **Step 2: Run** `ww test backend --raw settings.tests.test_options`. Expected: import error for `settings.options`.

- [ ] **Step 3: Write `settings/options.py`.** `default_of` is `settings_get(option.key, option.default)`, with `None` read as `option.default`. Mode choices come from `case_handler.recheck.MODES`, `ai_recovery.MODES` and `workflows.compare.OFF, COMPARE` only if the import makes no cycle, else literals plus a test that compares them. Lists: strip, drop empty, drop repeats, at most 200 entries of 253 characters, no inner spaces; domains and endings are lowercased and lose a leading dot, mail server names are kept as typed. Empty lists are allowed. `help` says in one or two plain sentences what the option changes; for the two URL lists it says an empty list means the built-in one.

- [ ] **Step 4: Run** the same command. Expected: OK.

- [ ] **Step 5: Commit** `feat(settings): list the analysis options and their limits`

### Task 2: Save, reset, history and API

**Files:**
- Modify: `Suspicious/Suspicious/settings/models.py`, `api/views/settings.py`, `api/urls.py`
- Create: `Suspicious/Suspicious/settings/migrations/0020_settingchange.py` (with `makemigrations`)
- Test: `Suspicious/Suspicious/api/tests/test_analysis_options.py`

**Interfaces:**
- Consumes: `OPTIONS`, `clean`, `default_of`.
- Produces: model `SettingChange(key CharField(200, db_index), reset BooleanField, old_value JSONField(null), new_value JSONField(null), user FK(null, SET_NULL), created_at auto_now_add)`.
- `GET /api/settings/analysis/` → `{"options": [OptionState]}`.
- `PUT /api/settings/analysis/<key>/` with `{"value": v}` → `OptionState`; 400 `{"error": str}`; 404 unknown key. `DELETE` on the same URL resets → `OptionState`.
- `OptionState`: `key, group, label, help, kind, choices, minimum, maximum, confirm, value, default, changed: bool, last_change: {"user": str | null, "at": iso, "reset": bool} | null`.
- `changed` is true when a `RuntimeConfig` row with the key exists. `value` is `get_config(key, default_of(option))`; for `hours`, missing types read as 0; a stored value that `clean` refuses is returned as stored.

- [ ] **Step 1: Write the failing tests** (client and group set up as in `test_connector_settings_apply.py`, `cache.clear()` in `setUp`)

```python
def test_save_is_what_the_application_reads_and_is_recorded(self):
    res = self.client.put("/api/settings/analysis/url_analysis.max_per_domain/", {"value": 3}, format="json")
    self.assertEqual(res.status_code, 200)
    self.assertEqual(get_config("url_analysis.max_per_domain"), 3)
    self.assertTrue(res.data["changed"])
    self.assertEqual(res.data["last_change"]["user"], "cfg-admin")

def test_reset_goes_back_to_the_default(self):
    # save 3, then DELETE: no RuntimeConfig row, get_config back to default_of,
    # changed False, last_change["reset"] True, two SettingChange rows

def test_refused_value_changes_nothing(self):
    # PUT 0: 400 with "error", no RuntimeConfig row, no SettingChange

def test_unknown_key_is_refused(self):
    # PUT and DELETE "database.password": 404, no row

def test_cert_may_and_others_may_not(self):
    # CERT group: GET 200; user with no group: GET, PUT, DELETE 403

def test_a_wrong_stored_value_does_not_break_the_page(self):
    # rows url_analysis.max_per_domain="many", analysis.reuse_hours={"url": 24}: GET 200

def test_a_row_written_outside_the_page_has_no_last_change(self):
    # row exists, no SettingChange: changed True, last_change None

def test_seeding_keeps_a_saved_option(self):
    # save, call_command("seed_config"), get_config still the saved value
```

- [ ] **Step 2: Run** `ww test backend --raw api.tests.test_analysis_options`. Expected: 404 failures.

- [ ] **Step 3: Add the model, the migration and the two views** (`AnalysisOptionListView`, `AnalysisOptionView`). Save is `update_or_create(scope="backend", key=key)`; reset deletes every row with the key. Row and history are written in one transaction, `invalidate_cache(key)` on commit (the tests use `captureOnCommitCallbacks(execute=True)`). URL pattern `settings/analysis/<str:key>/`.

- [ ] **Step 4: Run** `ww test backend --raw settings api`. Expected: OK.

- [ ] **Step 5: Commit** `feat(api): read, save and reset the analysis options`

### Task 3: The Settings section

**Files:**
- Modify: `suspicious-ui/src/features/settings/api.ts`, `components/sections.tsx`
- Create: `suspicious-ui/src/features/settings/components/AnalysisOptionsPanel.tsx`
- Test: `suspicious-ui/src/features/settings/components/__tests__/AnalysisOptionsPanel.test.tsx`

**Interfaces:**
- Consumes: the three endpoints of Task 2.
- Produces: `type AnalysisOption` (the `OptionState` fields), `fetchAnalysisOptions(): Promise<AnalysisOption[]>`, `saveAnalysisOption(key, value: unknown): Promise<AnalysisOption>`, `resetAnalysisOption(key): Promise<AnalysisOption>`, `AnalysisOptionsPanel`, section key and kind `analysis_options` (group `scoring`, title "Analysis options", subtitle "URL analysis, re-checks and detection, with defaults.").

- [ ] **Step 1: Write the failing tests** (api module mocked, `renderWithProviders`, as in `FeederPanel.test.tsx`)

```tsx
it("shows each group and saves one option");            // change the number, click its Save: saveAnalysisOption("url_analysis.max_per_domain", 3)
it("offers reset only on a changed option");             // disabled when changed is false; click calls resetAnalysisOption(key)
it("asks before enforcing re-checks");                   // choose "enforce", Save: dialog; no call until confirmed
it("keeps the typed value and shows why a save failed"); // reject with { response: { data: { error: "At most 100." } } }
it("keeps another option's draft after a save");
it("sends a list one entry per line");                   // "zip\n\n mov " -> ["zip", "mov"]
it("says who changed an option, or that it was set outside this page");
it("says so when the options cannot be loaded");
```

- [ ] **Step 2: Run** `pnpm test AnalysisOptionsPanel`. Expected: FAIL, module not found.

- [ ] **Step 3: Write the panel.** One card per group, one row per option with its label, help, default, field, Save and Reset. Fields by `kind`: Switch, number field (`int`, `number`), select (`choice`), multiline one per line (`list`), comma-separated field (`numbers`), four number fields (`hours`). Save is enabled when the draft differs from the value. A save or reset replaces only that option in the query cache. `useReportUnsaved("analysis_options", anyDraftDirty)`. Confirmation uses `ConfirmDialog` when the draft is in `confirm`, with a body saying it can change the verdicts of closed cases. Every field has an accessible name from the label.

- [ ] **Step 4: Run** `pnpm test`, `pnpm lint`, `pnpm build`. Expected: all pass.

- [ ] **Step 5: Commit** `feat(ui): change the analysis options on the Settings page`

### Task 4: Docs and browser check

**Files:**
- Modify: `CONFIG.md`, `CHANGELOG.md`, `docs/testing/browser-checks/README.md`
- Create: `docs/testing/browser-checks/analysis-options.md`

- [ ] **Step 1: Write** a short CONFIG.md section (the options are on Settings, Analysis options; a value saved there wins over `settings.json`; Reset returns to it), one CHANGELOG line, and the browser check in the format of `connector-config-save.md`: open the section, save and reload, reset, the enforce confirmation (cancel it), a refused value, the unsaved-changes prompt, dark theme.
- [ ] **Step 2: Run** `ww test backend --raw suspicious settings api common connectors profiles` (background, about 17 minutes) and `pnpm test`. Expected: OK.
- [ ] **Step 3: Commit** `docs: analysis options on the Settings page`
