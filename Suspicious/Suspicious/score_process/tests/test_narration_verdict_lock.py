from django.test import SimpleTestCase

from score_process.scoring.explanation.adapters import _BANDS
from score_process.scoring.narration.verdict_lock import (
    _BAND_WORDS,
    render_fixed_facts,
    validate_narration,
)


class RenderFixedFactsTest(SimpleTestCase):
    def test_includes_all_facts_verbatim(self):
        verdict = {"band": "Dangerous", "score": 9.5, "confidence": 85, "rule": "malicious-count"}
        text = render_fixed_facts(verdict)
        self.assertIn("Dangerous", text)
        self.assertIn("9.5", text)
        self.assertIn("85", text)
        self.assertIn("malicious-count", text)


class ValidateNarrationTest(SimpleTestCase):
    def test_matching_band_passes(self):
        verdict = {"band": "Dangerous", "score": 9.5, "confidence": 85, "rule": "malicious-count"}
        text = "This case is Dangerous. Multiple analyzers flagged the URL as malicious."
        result = validate_narration(text, verdict)
        self.assertTrue(result.passed)
        self.assertEqual(result.reasons, [])

    def test_contradicting_band_fails(self):
        verdict = {"band": "Dangerous", "score": 9.5, "confidence": 85, "rule": "malicious-count"}
        text = "Overall, this case appears Safe and no action is required."
        result = validate_narration(text, verdict)
        self.assertFalse(result.passed)
        self.assertTrue(any("Safe" in r for r in result.reasons))

    def test_no_verdict_language_passes(self):
        verdict = {"band": "Suspicious", "score": 5.0, "confidence": 60, "rule": "weighted-malicious-share"}
        text = "VirusTotal reported 3 of 70 engines flagged this domain. GTI found no prior reputation data."
        result = validate_narration(text, verdict)
        self.assertTrue(result.passed)

    def test_fabricated_confidence_fails(self):
        verdict = {"band": "Dangerous", "score": 9.5, "confidence": 90, "rule": "malicious-count"}
        text = "We are Dangerous with 40% confidence based on the available evidence."
        result = validate_narration(text, verdict)
        self.assertFalse(result.passed)
        self.assertTrue(any("40" in r for r in result.reasons))

    def test_close_confidence_within_tolerance_passes(self):
        verdict = {"band": "Dangerous", "score": 9.5, "confidence": 90, "rule": "malicious-count"}
        text = "This is Dangerous with roughly 88% confidence."
        result = validate_narration(text, verdict)
        self.assertTrue(result.passed)

    def test_negated_contradicting_band_does_not_fail(self):
        verdict = {"band": "Safe", "score": 0.0, "confidence": 90, "rule": "no-malicious-sources"}
        text = "No suspicious indicators were found. Nothing dangerous was detected."
        result = validate_narration(text, verdict)
        self.assertTrue(result.passed)

    def test_negated_band_via_contraction_does_not_fail(self):
        verdict = {"band": "Dangerous", "score": 9.5, "confidence": 85, "rule": "malicious-count"}
        text = "This message is not safe to open; do not click the link."
        result = validate_narration(text, verdict)
        self.assertTrue(result.passed)

    def test_decimal_percentage_parsed_correctly(self):
        verdict = {"band": "Dangerous", "score": 9.5, "confidence": 90, "rule": "malicious-count"}
        text = "This is Dangerous with roughly 88.5% confidence."
        result = validate_narration(text, verdict)
        self.assertTrue(result.passed)

    def test_unrelated_percentage_not_flagged(self):
        verdict = {"band": "Suspicious", "score": 4.8, "confidence": 55, "rule": "group-worst-of"}
        text = "Only about 5% of security engines flagged this domain as suspicious."
        result = validate_narration(text, verdict)
        self.assertTrue(result.passed)

    def test_negation_many_words_before_band_in_same_sentence_does_not_fail(self):
        # Observed on a real Ollama generation: negation and the band word
        # were 59 characters apart, past a fixed-width lookback window.
        verdict = {"band": "Suspicious", "score": 4.8, "confidence": 55, "rule": "group-worst-of"}
        text = (
            "The confidence level of 55 out of 100 indicates that while there "
            "are some red flags, the evidence is not strong enough to "
            "conclusively label the case as highly dangerous."
        )
        result = validate_narration(text, verdict)
        self.assertTrue(result.passed)


class BandWordsPinnedTest(SimpleTestCase):
    def test_band_words_match_canonical_bands(self):
        self.assertEqual(set(_BAND_WORDS), _BANDS)


class ReassurancePhraseTest(SimpleTestCase):
    """For a Suspicious, Dangerous or Inconclusive case a reassuring phrase fails the lock, negated or not."""

    _PHRASES = (
        "harmless", "benign", "is legitimate", "are legitimate", "appears legitimate", "appears to be legitimate",
        "looks legitimate", "seems legitimate", "seems to be legitimate", "is a legitimate", "is genuine",
        "is authentic", "nothing to worry", "no action needed", "no action is needed",
        "no further action", "safe to open", "safe to click", "nothing alarming", "not a threat", "no threat",
        "no cause for concern", "can be ignored",
    )

    def _verdict(self, band):
        return {"band": band, "score": 5, "confidence": 70, "rule": "r"}

    def test_each_phrase_fails_a_dangerous_case(self):
        for phrase in self._PHRASES:
            with self.subTest(phrase=phrase):
                result = validate_narration(f"The analyzers flagged it. It is {phrase.upper()} in their view.",
                                            self._verdict("Dangerous"))
                self.assertFalse(result.passed)
                self.assertTrue(any(phrase in r for r in result.reasons), result.reasons)

    def test_suspicious_and_inconclusive_fail_too(self):
        for band in ("Suspicious", "Inconclusive"):
            with self.subTest(band=band):
                self.assertFalse(validate_narration("The attachment looks harmless.", self._verdict(band)).passed)

    def test_negation_elsewhere_in_the_sentence_does_not_excuse_a_phrase(self):
        result = validate_narration("There is no doubt the sender is legitimate.", self._verdict("Dangerous"))
        self.assertFalse(result.passed)

    def test_not_or_never_right_before_the_phrase_is_a_warning(self):
        # Keeps the existing "not safe to open" case passing: the word right before turns it around.
        for text in ("It is not harmless.", "It is never safe to click such links.", "This is not safe to open."):
            with self.subTest(text=text):
                self.assertTrue(validate_narration(text, self._verdict("Dangerous")).passed)

    def test_word_boundaries(self):
        for text in ("The sender is illegitimate.", "The page acted legitimately at first.", "Harmlessness unknown."):
            with self.subTest(text=text):
                self.assertTrue(validate_narration(text, self._verdict("Dangerous")).passed)

    def test_a_clean_dangerous_narration_passes(self):
        text = ("This case is Dangerous. The link leads to a page that imitates a sign-in form and "
                "two reputation sources list the domain as malicious.")
        self.assertTrue(validate_narration(text, self._verdict("Dangerous")).passed)

    def test_phrases_are_allowed_for_a_safe_case(self):
        for phrase in self._PHRASES:
            with self.subTest(phrase=phrase):
                self.assertTrue(validate_narration(f"The mail is {phrase}.", self._verdict("Safe")).passed)

    def test_band_word_negation_is_unchanged(self):
        self.assertTrue(validate_narration("This is not safe at all.", self._verdict("Dangerous")).passed)
        self.assertFalse(validate_narration("This is safe.", self._verdict("Dangerous")).passed)

    def test_describing_what_phishing_imitates_passes(self):
        for text in ("The page imitates a legitimate sign-in page.", "It shows a legitimate-looking login form.",
                     "The mail borrows the logo of the legitimate brand.",
                     "The attachment is a benign-looking invoice that runs a macro."):
            with self.subTest(text=text):
                self.assertTrue(validate_narration(text, self._verdict("Dangerous")).passed)

    def test_calling_the_mail_legitimate_fails(self):
        for text in ("The sender is legitimate.", "This looks legitimate."):
            with self.subTest(text=text):
                self.assertFalse(validate_narration(text, self._verdict("Dangerous")).passed)
