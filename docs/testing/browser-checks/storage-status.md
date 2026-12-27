# Browser check: Settings > Storage

Paste the prompt below into the Claude browser extension, signed in to the dev UI as a superuser.

---

Check the Storage settings page at http://localhost:9021/settings/storage. Do not change any setting.

1. The page shows the provider, "Sign-in" ("Stored access keys" on the dev stack), the endpoint and a table of nine buckets with their purpose (ten while the Markdown report connector is on). No access key, secret or
   password appears anywhere on the page or in the responses of `/api/settings/storage/`.
2. Press **Test**. The button reads "Testing…" and cannot be pressed again, then a line "Test finished: ..." appears and every row has a result: "OK",
   "Not created yet", or "Failed: ..." with a short reason.
3. Press **Test** again: the results are the same.
4. Narrow the window to 400 px: long bucket names wrap and nothing is cut off.
5. Sign in as a CERT user who is not an Admin: "Storage" is not in the settings menu, and opening the address
   does not show the page.

Report each step as pass or fail, with what you saw for a failure.
