# Mail images: browser check
Built in: `feat/branding-images`   Date: 2026-12-25
Needs: an Admin or CERT account and an account with neither role; `/settings/branding`; 1280 px window. Network panel open, filter on `branding`. A small test PNG, JPEG, GIF, WebP and SVG, one picture over 1 MB, and a text file renamed to `.png`. Changes data: press Reset on both images when done.

## Steps
1. Open Settings, section "Branding" under Integrations. Expect: two cards, "Company logo" and "Suspicious logo"; without uploads the first says "No image", the second shows the Suspicious logo; both Reset disabled.
2. Upload a wide PNG as the company logo. Expect: `PUT .../branding/company/` 200, preview on a dark background, "Changed by <you>". Reload: still there.
3. Upload the JPEG, the GIF and the WebP in turn. Expect: each replaces the preview.
4. Choose the SVG, then the renamed text file. Expect: a reason under the card, the preview unchanged.
5. Choose the file over 1 MB. Expect: "The file is larger than 1 MB." and no request in the network panel.
6. Press Reset. Expect: `DELETE` 200, "No image", "Reset by <you>".
7. Keyboard only: Tab to "Upload image" and open the file chooser with Enter and with Space. Expect: visible focus, the chooser opens.
8. Switch to the dark and high-contrast themes, then 390 px. Expect: text readable, no sideways scroll.
9. Sign in as the account without the role and open `/settings/branding`. Expect: no settings; a direct `GET /api/settings/branding/` answers 403.
10. With a company logo uploaded, submit a made-up test mail with no real content and open the acknowledgement in the test mailbox. Expect: the logo at the top, social icons shown, no "show images" prompt for them.
    PASS / FAIL: a broken image, or the logo listed as a separate download only.

## Report
step | PASS/FAIL | seen | screenshot
