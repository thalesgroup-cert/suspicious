# Saving a connector's settings: browser check
Built in: `fix/deploy-runs-new-image`   Date: 2026-12-24
Needs: an Admin account with `manage_settings`; `/settings/connectors`; the MISP connector with a saved address. Network panel open, filter on `config`. Changes data: note the values before you start and put them back.

## Steps
1. Open MISP, Configuration. Change only the primary URL, press Save changes. Expect: the `PUT .../misp/config/` body holds `instances.primary.url` and nothing else; 200.
   PASS: one field in the body. FAIL: other fields, or `********` anywhere in it.
2. Close the drawer and open it again. Expect: the new URL, every other field as before, keys still shown as set.
3. Type in a field, then put the old text back and press Save changes. Expect: an empty body, 200, nothing changes.
4. Empty the primary URL and save. Expect: "this field is required" on that field.
5. Two tabs on the MISP drawer. In tab A turn "ssl verify" off and save. In tab B, without reloading, change only the URL and save. Expect: after reload both changes are there.
   PASS / FAIL: tab B puts "ssl verify" back.
6. (operator) Run `make seed-config`. Expect: it names `instances.primary.url` as kept, without its value, and the drawer still shows your URL.
7. Put the original values back, and clear them from the row's `page_values` in the Django admin (enter `{}`).

## Report
step | PASS/FAIL | seen | screenshot
