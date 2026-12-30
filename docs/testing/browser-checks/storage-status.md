# Browser check: Settings > Storage

Paste the prompt below into the Claude browser extension, signed in to the dev UI as a superuser.

---

Check the Storage settings page at http://localhost:9021/settings/storage. Change only what steps 7 to 9 say.

1. The page shows the provider, "Sign-in" ("Stored access keys" on the dev stack), the endpoint and a table of nine buckets with their purpose (ten while the Markdown report connector is on). No secret or password (the access key ID does show, in the superuser form) appears anywhere on the page or in the responses of `/api/settings/storage/`.
2. Press **Test**. The button reads "Testing…" and cannot be pressed again, then a line "Test finished: ..." appears and every row has a result: "OK",
   "Not created yet", or "Failed: ..." with a short reason.
3. Press **Test** again: the results are the same.
4. Narrow the window to 400 px: long bucket names wrap and nothing is cut off.
5. Sign in as a CERT user who is not an Admin: "Storage" is not in the settings menu, and opening the address
   does not show the page.

6. As a superuser, a "Change the storage" form is under the table, filled with the current values; "Save" is
   disabled and no secret is filled in.
7. Change "Feeder bucket" by adding `-check`, press **Save**: a warning about files staying behind appears.
   Do **not** press "Save anyway". Reload the page: the old name is back.
8. Type `eu-check` in "Region", press **Save**: "Saved." appears and the table still tests OK. Clear the region
   and save again.
9. On the profile page, upload an avatar: it shows, and its address starts with `/api/profile/avatar/file/`.
10. Narrow the window to 400 px: the form's fields stay inside the card.

Report each step as pass or fail, with what you saw for a failure.
