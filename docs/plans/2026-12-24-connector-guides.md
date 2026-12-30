# Connector setup guides (part 2 of the minimal-stack design)

Spec: `docs/specs/2026-12-24-minimal-stack-connector-guides-design.md`.

1. Test first: every `connectors/contrib/<name>/connector.py` has a `SETUP.md` with the four headings in order; the connector API returns it as `setup_guide`.
2. Serve the file in `api/views/connectors.py`; add the serializer field.
3. Write the guides from each connector's manifest and health check.
4. `SetupGuide` component on the drawer's Overview tab: headings, lists, code blocks and inline code only, no raw HTML. Open when the connector is disabled or its last test failed; collapsed otherwise.
5. Browser check file; full suites; branch review.

Ruling: the spec's test that every `--profile` named in a guide exists moves to part 1. The profiles do not exist yet, so the guides describe the compose file as it is today.
