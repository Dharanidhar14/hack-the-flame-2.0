from official import us_reports_candidates
from search import Candidate


def test_us_reports_explicit_citation():
    leads = us_reports_candidates("Alpha v. Beta, 301 U.S. 127 (1940): explain the holding", Candidate)
    assert len(leads) == 1
    assert leads[0].url == "https://www.law.cornell.edu/supremecourt/text/301/127"
    assert leads[0].published is None


def test_us_reports_reject_other_reporters_or_unbounded_input():
    assert not us_reports_candidates("52 F.3d 211; United States 2025", Candidate)
    assert not us_reports_candidates("0 U.S. 0", Candidate)
    assert not us_reports_candidates("10000 U.S. 6", Candidate)
    leads = us_reports_candidates("12 U.S. 3 and 12 U.S. 3; 20 U.S. 7; 30 U.S. 9", Candidate)
    assert len(leads) == 2


def test_citation_only_removed_for_matching_source_and_claim():
    from extract import _citation_evidence_query
    q = "Alpha v. Beta, 301 U.S. 127 (1940). Quote the exact decisive sentence regarding the original permit restriction."
    u = "https://www.law.cornell.edu/supremecourt/text/301/127"
    assert _citation_evidence_query(u, q) == "Quote the exact decisive sentence regarding the original permit restriction."
    assert _citation_evidence_query(u.replace("/127", "/128"), q) == q
    assert _citation_evidence_query(u.replace("www.law.cornell.edu", "www.law.cornell.edu.evil.test"), q) == q
    assert _citation_evidence_query(u, "Alpha v. Beta, 301 U.S. 127 (1940). When was it decided?") .startswith("Alpha")
