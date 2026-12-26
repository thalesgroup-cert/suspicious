# Read-only API key: browser check
Built in: feat/mcp-server   Date: 2026-12-27
Needs: a Django superuser, the Django admin (`/admin/` on the backend), desktop width.

Make no data beforehand. Use a throwaway analyst account, not the superuser, as the key's owner.

## Steps
1. Admin, **API Keys**, **Add**. Expect: **User**, **Expiration** and a **Read only** box, not ticked, with the line
   "The key reads and changes nothing."
2. Pick the analyst, 1 day, tick **Read only**, save. Expect: the key is shown once with a copy button. Do not paste
   the key into the report or a screenshot.
3. Look at the list. Expect: a **Read only** column, ticked for the new key.
4. Open the new key. Expect: **Read only** ticked and greyed out. FAIL: it can be changed.
5. Create a second key without the box. Expect: not ticked in the list; older keys also not ticked.

Undo: delete both keys and the throwaway account.

## Report
step | PASS/FAIL | seen | screenshot
