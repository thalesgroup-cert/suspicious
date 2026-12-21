/** What a reporter should do with a message, by verdict. Plain words, no analysis detail. */
export function adviceFor(result: string | null | undefined): string {
  switch (String(result ?? "").toUpperCase()) {
    case "DANGEROUS":
      return "Do not click links or open attachments. Delete the message, and tell us if you already did either.";
    case "SUSPICIOUS":
      return "Do not click links or open attachments. Leave the message alone until the security team confirms.";
    case "SAFE":
      return "No threat was found. You can treat the message as normal, but stay careful with anything you did not expect.";
    case "INCONCLUSIVE":
      return "We could not decide. Treat the message as unsafe until the security team replies.";
    default:
      return "The analysis is not finished. Do not click links or open attachments yet; check back in a few minutes.";
  }
}
