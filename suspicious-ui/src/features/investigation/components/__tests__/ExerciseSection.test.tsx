import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import { ExerciseSection } from "../InvestigationOverview";
import { setExercise, type InvestigationDetails } from "@/features/investigation/api";

vi.mock("@/features/investigation/api", () => ({ getFindings: vi.fn().mockResolvedValue([]), setFindingReview: vi.fn(), setExercise: vi.fn(), askCaseQuestion: vi.fn(), getWorkflowRun: vi.fn().mockResolvedValue(null) }));

const details = (over: Record<string, unknown>) =>
  ({ id: 7, is_exercise: false, case_infos: {}, ...over }) as unknown as InvestigationDetails;

function setup(d: InvestigationDetails, canEdit: boolean) {
  const qc = new QueryClient();
  return render(
    <QueryClientProvider client={qc}>
      <ExerciseSection caseId={7} d={d} canEdit={canEdit} />
    </QueryClientProvider>,
  );
}

describe("ExerciseSection", () => {
  it("hides for a non-exercise case when the viewer cannot edit", () => {
    const { container } = setup(details({}), false);
    expect(container).toBeEmptyDOMElement();
  });

  it("shows the matched domain and no buttons for a read-only viewer", () => {
    setup(details({ is_exercise: true, case_infos: { exercise_domain: "sim.test", exercise_source: "auto" } }), false);
    expect(screen.getByText(/campaign domain sim\.test/)).toBeInTheDocument();
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("lets an investigator mark a case, then hand it back to the rule", async () => {
    const spy = vi.mocked(setExercise).mockResolvedValue({ is_exercise: true, exercise_source: "analyst", exercise_domain: "" });
    setup(details({ is_exercise: false, case_infos: { exercise_source: "analyst" } }), true);
    await userEvent.click(screen.getByRole("button", { name: "Mark as exercise" }));
    await waitFor(() => expect(spy).toHaveBeenCalledWith(7, true));
    await userEvent.click(screen.getByRole("button", { name: "Let the campaign list decide" }));
    await waitFor(() => expect(spy).toHaveBeenCalledWith(7, null));
  });
});
