import { render, screen } from "@testing-library/react";
import { test, expect } from "vitest";
import { CaseNarrationSection } from "../components/CaseNarrationSection";
import type { CaseNarration } from "../api";

const narration: CaseNarration = {
  text: "First paragraph.\n\nSecond paragraph.",
  model: "example-model",
  generated_at: "2026-12-01T10:00:00+00:00",
};

test("renders a labelled block with model and time", () => {
  render(<CaseNarrationSection narration={narration} />);
  expect(screen.getByRole("heading", { name: "AI-written summary" })).toBeInTheDocument();
  expect(screen.getByText(/AI-written summary, checked against the verdict, not reviewed by an analyst/)).toBeInTheDocument();
  expect(screen.getByText(/example-model/)).toBeInTheDocument();
  expect(screen.getByText(/First paragraph\./)).toBeInTheDocument();
});

test("renders nothing without a narration", () => {
  const { container } = render(<CaseNarrationSection narration={null} />);
  expect(container).toBeEmptyDOMElement();
});

test("model text is shown as text, never as markup", () => {
  const hostile = "<img src=x onerror=alert(1)><b>bold</b> [link](https://bad.example)";
  const { container } = render(<CaseNarrationSection narration={{ ...narration, text: hostile }} />);
  expect(container.querySelector("img")).toBeNull();
  expect(container.querySelector("b")).toBeNull();
  expect(container.querySelector("a")).toBeNull();
  expect(screen.getByText(hostile)).toBeInTheDocument();
});

test("shows the model's markdown markers as plain words", () => {
  const { container } = render(<CaseNarrationSection narration={{ ...narration, text: "## Verdict\n**Dangerous** mail.\n- asks for payment" }} />);
  expect(container.textContent).toContain("Verdict\nDangerous mail.\n• asks for payment");
});
