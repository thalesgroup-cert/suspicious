import json

from suspicious_mcp import shape
from tests import fixtures as f


def text(result):
    return json.dumps(result, ensure_ascii=False).lower()


def all_results():
    return [shape.search_result(f.SEARCH, 1), shape.case_result(f.DETAIL, f.FINDINGS),
            shape.campaigns_result(f.SUMMARY), shape.campaign_result(f.CAMPAIGN)]


def test_nothing_secret_appears_in_any_result():
    for result in all_results():
        assert "secret" not in text(result)
        assert result["notice"] == shape.NOTICE


def test_the_case_keeps_what_an_analyst_needs():
    case = shape.case_result(f.DETAIL, f.FINDINGS)
    assert (case["case_id"], case["verdict"], case["score"], case["reviewed"]) == (7, "DANGEROUS", 8.5, False)
    assert case["subject_or_value"] == "Invoice for [private] from [address]"
    assert case["threat"] == {"label": "phishing", "category": "credential", "source": "ai"}
    assert case["analyzers"] == [{"name": "VirusTotal", "verdict": "malicious", "status": "Success", "target": "URL"}]
    assert case["observables"] == [{"value": "http://evil.example/a", "type": "url", "verdict": "Dangerous",
                                    "confidence": 0.8}]
    assert [x["value"] for x in case["findings"]] == ["http://evil.example/x?u=[private]&t=1", "billing@evil.example"]
    assert case["findings"][0]["real"] is True


def test_invisible_characters_are_removed_and_cannot_hide_an_address():
    assert shape.clean("a‮b​c\x00d\ne") == "abcd e"
    assert shape.scrub(shape.clean("x vic​@corp.example y"), ["vic@corp.example"]) == "x [private] y"


def test_long_strings_and_lists_are_cut_and_say_so():
    long = {**f.DETAIL, "info": "a" * 5000}
    findings = {"findings": [{"kind": "url", "value": f"http://e.example/{i}", "decision": "analyzed"}
                             for i in range(1000)]}
    case = shape.case_result(long, findings)
    assert case["subject_or_value"].endswith("[cut]") and len(case["subject_or_value"]) < 320
    assert len(case["findings"]) == shape.LIST_LIMIT
    assert case["findings_omitted"] == 1000 - shape.LIST_LIMIT


def test_missing_and_wrong_typed_fields_do_not_crash():
    for bad in ({}, {"case_infos": None, "analyzer_reports": "x", "observable_group": [], "watch_rules": {}}):
        assert shape.case_result(bad, {"findings": None})["findings"] == []
    assert shape.search_result({"results": [None]}, 1)["cases"] == []
    assert shape.campaigns_result({})["campaigns"] == []
    assert shape.campaign_result({"members": 3})["members"] == []


def test_an_address_without_a_dot_is_masked_in_subjects_and_a_lone_at_sign_stays():
    found = shape.search_result({"results": [{"info": "from jdoe@intranet, meet @ 3pm"}]}, 1)
    assert found["cases"][0]["subject_or_value"] == "from [address], meet @ 3pm"


def test_a_huge_string_stays_quick():
    import time

    start = time.monotonic()
    shape.search_result({"results": [{"info": "a" * 1_000_000}] * 20}, 1)
    assert time.monotonic() - start < 2
