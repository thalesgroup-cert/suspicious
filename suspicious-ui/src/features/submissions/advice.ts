/** What a reporter should do with a message. A case still being analyzed has no verdict yet, whatever result it carries. */
export function adviceFor(result: string | null | undefined, status?: string | null): string {
  const running = ["NEW", "IN_PROGRESS"].includes(String(status ?? "").toUpperCase());
  if (running) return "The analysis is not finished. Do not click links or open attachments yet; check back in a few minutes.";
  switch (String(result ?? "").toUpperCase()) {
    case "DANGEROUS":
      return "Do not click links or open attachments. Delete the message, and tell us if you already did either.";
    case "SUSPICIOUS":
      return "Do not click links or open attachments. Leave the message alone until the security team confirms.";
    case "SAFE":
    case "ALLOW_LISTED":
      return "No threat was found. You can treat the message as normal, but stay careful with anything you did not expect.";
    case "FAILURE":
      return "The message could not be analyzed. Treat it as unsafe and contact the security team.";
    default:
      return "We could not decide. Treat the message as unsafe until the security team replies.";
  }
}
