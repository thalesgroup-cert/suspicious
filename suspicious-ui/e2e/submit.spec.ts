import { test, expect, type Page } from "@playwright/test";

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

const ME_RESPONSE = {
  id: 1,
  username: "alice",
  email: "alice@corp.test",
  groups: ["CERT"],
};

async function mockAuthenticatedUser(page: Page) {
  await page.route("**/api/auth/me/", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(ME_RESPONSE) })
  );
}

async function mockSubmitConfig(page: Page) {
  // Route for the submit config endpoint (returns suspicious email address)
  await page.route("**/api/submit/config/**", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify("suspicious@corp.test"),
    })
  );
  // Also catch any generic settings/config endpoint
  await page.route("**/api/**/config**", (route) => {
    if (!route.request().url().includes("auth")) {
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify("suspicious@corp.test"),
      });
    } else {
      route.continue();
    }
  });
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test.describe("Case submission flow", () => {
  test.beforeEach(async ({ page }) => {
    await mockAuthenticatedUser(page);
    await mockSubmitConfig(page);
  });

  test("submit page renders both submission modes", async ({ page }) => {
    await page.goto("/submit");

    const group = page.getByRole("group", { name: "Submission type" });
    await expect(group.getByRole("button", { name: /^Indicators/ })).toBeVisible();
    await expect(group.getByRole("button", { name: /^File/ })).toBeVisible();
  });

  test("indicators mode is the default", async ({ page }) => {
    await page.goto("/submit");
    await expect(page.getByRole("button", { name: /^Indicators/ })).toHaveAttribute("aria-pressed", "true");
    await expect(page.getByRole("textbox").first()).toBeVisible();
    await expect(page.getByText("Drag and drop or click to browse")).toHaveCount(0);
  });

  test("switching to file mode shows a drop zone", async ({ page }) => {
    await page.goto("/submit");
    await page.getByRole("button", { name: /^File/ }).click();
    await expect(page.getByText("Drag and drop or click to browse")).toBeVisible();
  });

  test("switching to artifact mode shows text input", async ({ page }) => {
    await page.goto("/submit");

    // Indicators is the default; switch away and back to exercise the toggle
    await page.getByRole("button", { name: /^File/ }).click();
    await page.getByRole("button", { name: /^Indicators/ }).click();

    // A text input should appear
    const input = page.getByRole("textbox").first();
    await expect(input).toBeVisible();
  });

  test("submit button disabled when artifact input is empty", async ({ page }) => {
    await page.goto("/submit");

    const submitBtn = page.getByRole("button", { name: /submit|analyze|send/i });
    await expect(submitBtn).toBeDisabled();
  });

  test("fills artifact form and submits a URL", async ({ page }) => {
    let submissionPayload: unknown = null;

    await page.route("**/api/submit/indicators/", async (route) => {
      submissionPayload = JSON.parse(route.request().postData() ?? "{}");
      await route.fulfill({
        status: 201,
        contentType: "application/json",
        body: JSON.stringify({
          status: "success",
          accepted: true,
          case_id: 42,
          observable_count: 1,
          skipped: [],
        }),
      });
    });
    // The list and drawer the page lands on after submitting.
    await page.route("**/api/submissions/**", (route) => {
      const row = {
        id: 42,
        reporter_email: "alice@corp.test",
        status: "PENDING",
        info: "Submitted link",
        artifact: "http://evil.example.com/phishing",
        created_at: "2026-04-01T10:00:00Z",
        tests_done: 0,
        type: "URL",
        result: "Inconclusive",
        is_challengeable: false,
        is_challenged: false,
      };
      const detail = /\/submissions\/\d+\/$/.test(route.request().url());
      const body = detail
        ? { ...row, analyzer_reports: [], case_infos: {} }
        : { count: 1, next: null, previous: null, results: [row] };
      return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
    });

    await page.goto("/submit");

    const input = page.getByRole("textbox").first();
    await expect(input).toBeVisible();
    await input.fill("http://evil.example.com/phishing");

    const submitBtn = page.getByRole("button", { name: /submit|analyze|send/i });
    await expect(submitBtn).not.toBeDisabled();
    await submitBtn.click();

    // Success: either a snackbar or navigation away from submit page
    await expect(
      page.locator("#notistack-snackbar", {
        hasText: "Submitted: 1 indicator(s), case #42",
      })
    ).toBeVisible({ timeout: 5_000 });
    // The page it lands on loads the new case.
    await expect(page).toHaveURL(/\/submissions\?q=42&open=42/);
    await expect(page.getByRole("dialog", { name: "#42" })).toContainText("http://evil.example.com/phishing");
    await expect(page.getByText("Request failed.")).toHaveCount(0);
    expect(submissionPayload).toMatchObject({ indicators: "http://evil.example.com/phishing" });
  });
});
