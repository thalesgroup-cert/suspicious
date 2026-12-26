# Sign-in settings: browser check
Built in: `feat/sign-in-settings`   Date: 2026-12-26
Needs: a superuser and an Admin who is not one; `/settings/sign_in`; 1280 px window. Network panel open, filter on `sign-in`. A throwaway LDAP server and OIDC provider if you have them. Changes data: note the current values and put them back. Keep a second window signed in as the superuser.

## Steps
1. As superuser, open Settings, section "Sign-in". Expect: LDAP and OIDC cards, secret fields empty, the redirect URI shown, Save disabled.
2. Sign out. With SSO not set up, expect: no "Continue with SSO" button, the password sign-in works.
3. Enter a wrong directory address and press "Test directory". Expect: "The server could not be reached. ..." and no server output.
4. With a real directory: test with a username. Expect: "The directory answered."; an unknown name: "No account matches that username."
5. Save. Sign out, sign in as a directory account, without restarting anything. Expect: signed in.
6. Change the server address and Save without the password. Expect: a reason asking for it again.
7. Switch the certificate check off. Expect: the warning about the network path.
8. Fill the provider, client ID and a wrong secret, "Test provider". Expect: refused client or secret.
9. With a real provider: save, sign out. Expect within a minute: the SSO button, and a sign-in through it.
10. Empty the directory server, Save. Expect: saved without a password; directory accounts can no longer sign in.
11. Keyboard reaches every field and button, including "Choose a certificate file". Dark and high-contrast, then 390 px: no sideways scroll.
12. As the Admin: no "Sign-in" section; `GET /api/settings/sign-in/` answers 403.

## Report
step | PASS/FAIL | seen | screenshot
