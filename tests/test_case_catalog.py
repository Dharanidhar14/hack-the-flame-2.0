import asyncio
from datetime import date
import case_catalog

def test_reporter_exact_metadata_and_unsafe_urls():
    k=case_catalog.citation_key("Decision in 407 U.S. 514")
    assert k==("us",407,514)
    _,url=case_catalog.target(k)
    assert case_catalog.parse_url(url)==k
    assert case_catalog.parse_url(url+"?foo=bar") is None
    assert case_catalog.parse_url(url.replace("static.case.law","static.case.law.example")) is None
    data={"citations":[{"type":"official","cite":"407 U.S. 514"}],"name_abbreviation":"Example v. Example","decision_date":"1972-06-22"}
    assert case_catalog.validate_case(data,k)==("Example v. Example","407 U.S. 514",date(1972,6,22))
    assert case_catalog.validate_case(data,("us",407,515)) is None
    data["citations"][0]["type"]="parallel"
    assert case_catalog.validate_case(data,k) is None

def test_majority_and_dissent_are_distinct_and_headnotes_excluded():
    url=case_catalog.target(("us",407,514))[1]
    html='<div class="casebody" data-firstpage="514"><div class="head-matter"><p class="parties">A v. B</p><p class="headnotes">Editorial summary</p></div><article class="opinion" data-type="majority"><p>Actual majority text.</p></article><article class="opinion" data-type="dissent"><p>Actual dissent text.</p></article></div>'
    out=case_catalog.prepare_html(html,url)
    assert "Majority opinion" in out and "Actual majority text." in out
    assert "Dissenting opinion" in out and "Actual dissent text." in out
    assert "Editorial summary" not in out
    assert case_catalog.prepare_html(html,url.replace("0514","0515"))==html
    empty=html.split('<article')[0]+"</div>"
    assert case_catalog.prepare_html(empty,url)==empty

def test_claim_framing_removed_only_for_matching_reporter():
    url=case_catalog.target(("us",407,514))[1]
    query='Brief cites A v. B, 407 U.S. 514 (1972), claiming that an indefinite delay establishes a waiver. Quote the majority opinion.'
    assert case_catalog.claim_query(url,query)=="an indefinite delay establishes a waiver"
    assert case_catalog.claim_query(url.replace("0514","0515"),query) is None
    assert case_catalog.claim_query(url,'Claim cites 407 U.S. 514 for the claim: "A short delay establishes waiver."')=="A short delay establishes waiver."
