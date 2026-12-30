# Redo when a file is gone: browser check
Built in: `fix/feeder-attachments`   Date: 2026-12-30
Needs: a CERT account; a closed mail case with an attachment taken in by the feeder before this release (its file is gone), and one taken in after it. 1280 px window. Network panel open, filter on `redo`.

## Steps
1. Open the old case and note its verdict and score. Choose Redo analysis and confirm. Expect: `POST .../redo-analysis/` 400 and "A file of this case is no longer on the server. Submit it again to analyze it."
   PASS: the verdict and score are the same after a reload. FAIL: "Inconclusive", score 0, or a case that is being analyzed.
2. In the Investigations list, select the old case and the new one, and redo both. Expect: one queued, one skipped with the same message.
3. Open the new case once it is closed. Expect: file analyzers (FileInfo, YARA) listed for the attachment, and no "could not be sent to the file analyzers" in the case text.

## Report
step | PASS/FAIL | seen | screenshot
