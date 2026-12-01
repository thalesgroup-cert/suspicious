# Hypercare

Some reporters must never be answered by the automatic verdict alone: executives, for example. Hypercare sends every
finalised case of the listed reporters to the SOC, whatever its verdict, as an **automatic challenge**.

## How it works

1. Settings > Connectors > **Hypercare** (off by default): set `reporters` to the email addresses (or usernames) to watch,
   comma-separated, then enable the connector.
2. When a case of one of them is finalised, it is challenged for the reporter: the case moves to the contested state, a
   comment on the timeline says it was sent automatically (hypercare), and the SOC gets the same alert as for a reporter's
   own challenge: a TheHive alert when TheHive is enabled, otherwise a mail to the CERT users.
3. An analyst then reviews the case as usual and can change the verdict.

The case is challenged once; a redelivery does nothing.

## What is different from a reporter's challenge

- It proposes no verdict, so nothing is written to the AI label ledger as a training label.
- It is not counted in the reporter's own challenge statistics.
- Its reason starts with "Hypercare:", so it can be told apart in the case and in TheHive.
- It does not change the verdict; the reporter still gets the verdict mail.

## Limits

- It starts when the case is finalised, so the SOC hears about it as late as the analysis ends (usually minutes).
- Cases that fail analysis (status not Done) are not sent.
- The list is a connector setting, matched on the reporter's email or username. A reporter who submits from another
  address is a different reporter.
- Dashboards that count challenged cases will include hypercare cases.
