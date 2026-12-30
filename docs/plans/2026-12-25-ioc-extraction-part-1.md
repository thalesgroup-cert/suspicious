# IOC extraction, part 1: the extractor

Spec: [design](../specs/2026-12-25-ioc-extraction-design.md). Part 1 only: a pure module, no database,
no network, not wired into the mail pipeline.

**Interface** (`Suspicious/Suspicious/ioc_extract/extract.py`):

    extract(raw_mail: bytes, *, own_domains=(), allowed=lambda kind, value: False, qr_texts=()) -> Result
    Result.findings: list[Finding(kind, value, place, raw, decision, reason)]   # one per (kind, value, place)
    Result.dropped: int                                                          # values over the 500 cap

Reused: `common.visible_text`, `common.calendar_text`, `workflows.unpack`, `url_unwrap`, the public
suffix list used by `meioc`.

**Tasks**, each test first:
1. The 53 bench cases as tests (`ioc_extract/tests/test_extract.py`), then text rules: defang, URL, IP,
   hash, email, bare domain.
2. Places: HTML targets and visible text, headers, attachments, zip, calendar, QR texts.
3. Recorded-only kinds, rejection reasons, allow list, own domains, the cap, a timing test on hostile input.
