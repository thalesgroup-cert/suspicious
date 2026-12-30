import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { SetupGuide } from "@/features/settings/components/SetupGuide";
import { renderWithProviders } from "@/test/utils";

const GUIDE = `## What it needs

A server. **Mail leaves your platform.**

## Get it

- Run \`make init\`.
- Then start it.

\`\`\`
docker compose up -d cortex
# not ## a heading
\`\`\`

## Check it

<img src=x onerror=alert(1)> and [a link](javascript:alert(1))
`;

const toggle = () => screen.getByRole("button", { name: "Setup guide" });

describe("SetupGuide", () => {
  it("renders headings, lists, code blocks, inline code and bold", () => {
    renderWithProviders(<SetupGuide text={GUIDE} open />);
    expect(screen.getByRole("heading", { level: 4, name: "What it needs" })).toBeInTheDocument();
    expect(screen.getAllByRole("listitem").map((li) => li.textContent)).toEqual(["Run make init.", "Then start it."]);
    expect(screen.getByText("make init").tagName).toBe("CODE");
    expect(screen.getByText("Mail leaves your platform.").tagName).toBe("STRONG");
    expect(screen.getByText(/docker compose up/).textContent).toBe("docker compose up -d cortex\n# not ## a heading");
    expect(screen.queryByText(/\*\*|```/)).not.toBeInTheDocument();
  });

  it("never turns guide text into markup or links", () => {
    const { container } = renderWithProviders(<SetupGuide text={GUIDE} open />);
    expect(container.querySelector("img[src='x']")).toBeNull();
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
  });

  it("is closed until asked for unless the connector needs it", async () => {
    renderWithProviders(<SetupGuide text={GUIDE} open={false} />);
    expect(toggle()).toHaveAttribute("aria-expanded", "false");
    await userEvent.click(toggle());
    expect(toggle()).toHaveAttribute("aria-expanded", "true");
  });

  it("shows nothing without a guide", () => {
    renderWithProviders(<SetupGuide text="" open />);
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });
});
