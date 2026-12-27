"""Independent SEC accession, units, row and provenance safety checks."""
from datetime import date
from decimal import Decimal
import extract, sec_facts

URL="https://www.sec.gov/Archives/edgar/data/123456/000012345624000001/report.htm"
OTHER="0000123456-24-000002"
ACC="0000123456-24-000001"
SUB={"cik":"0000123456","name":"Example Industrial",
     "filings":{"recent":{"accessionNumber":[ACC],"primaryDocument":["report.htm"],"reportDate":["2023-12-31"],"filingDate":["2024-02-02"],"form":["10-K"]}}}

def fact(value,end="2023-12-31",acc=ACC,**kwargs):
    return {"val":value,"end":end,"accn":acc,"form":"10-K","filed":"2024-02-02",**kwargs}

def concept(label,rows,unit="USD"):
    return {"label":label,"units":{unit:rows}}

def sample():
    return {"cik":123456,"entityName":"Example Industrial","facts":{"us-gaap":{
        "Assets":concept("Assets",[fact(480_000_000),fact(440_000_000,"2022-12-31"),fact(999_000_000,acc=OTHER)]),
        "AssetsCurrent":concept("Assets, Current",[fact(120_000_000),fact(110_000_000,"2022-12-31")]),
        "LiabilitiesCurrent":concept("Liabilities, Current",[fact(52_000_000),fact(47_000_000,"2022-12-31")]),
        "NetIncomeLoss":concept("Net Income (Loss) Attributable to Parent",[fact(-3_500_000,start="2023-01-01"),fact(6_000_000,"2022-12-31",start="2022-01-01")]),
        "OtherAssets":concept("Other Assets",[fact(51),fact(52)]),
        "Debt":concept("Debt",[fact(100,"2025-12-31")]),
        "CommonStockSharesOutstanding":concept("Common Stock Shares Outstanding",[fact(900_000)],"shares")
    }}}

def document():
    b=sec_facts.build_bundle(SUB,sample(),URL)
    assert b
    d=extract.extract_document_from_html(b.html,URL)
    d.xbrl_alternate=True
    return b,d

def test_exact_accession_and_no_conflicting_or_future_values():
    b,_=document()
    rows={(r.concept,r.end):r for r in b.rows}
    assert rows['Assets','2023-12-31'].val==Decimal(480_000_000)
    assert all(r.val!=999_000_000 for r in b.rows)
    assert not any(r.concept in {'OtherAssets','Debt'} for r in b.rows)
    assert sec_facts.build_bundle(SUB,sample(),URL.replace('report.htm','different.htm')) is None
    assert sec_facts.parse_url(URL.replace('www.sec.gov','sec.gov.evil.com')) is None
    assert sec_facts.parse_url(URL+'?auth=token') is None

def test_multiple_periods_exact_rows_and_compound_cold_open(monkeypatch):
    _,d=document()
    monkeypatch.setattr(extract,'_load_document',lambda *a,**kw:d)
    q='Example Industrial 10-K current assets and current liabilities 2023 and 2022 in USD millions'
    outline=extract._inspect_impl({'contract':'agent-search/1','url':URL,'query':q},enable_browser=False)['outline']
    item=extract._open_impl({'contract':'agent-search/1','url':URL,'slice_id':outline[0]['slice_id']},enable_browser=False)
    assert 'AssetsCurrent' in item['content'] and 'LiabilitiesCurrent' in item['content']
    assert '120 million' in item['content'] and '110 million' in item['content']
    assert '52 million' in item['content'] and '47 million' in item['content']
    q='Example Industrial total assets and net income for 2023 in USD millions'
    outline=extract._inspect_impl({'contract':'agent-search/1','url':URL,'query':q},enable_browser=False)['outline']
    assert outline[0]['slice_id'].startswith('xbrl1:')
    o=extract._open_impl({'contract':'agent-search/1','url':URL,'slice_id':outline[0]['slice_id']},enable_browser=False)
    assert '480 million' in o['content'] and '-3.5 million' in o['content']
    # No fabricated layout claim or invented computed data.
    assert not any(v in o['content'] for v in ('999 million','52 USD'))

def test_rate_limits_and_challenges_not_retried():
    assert sec_facts.access_challenge('Request Rate Threshold Exceeded')
    assert sec_facts.access_challenge('Please sign in to use this data')
    assert not sec_facts.access_challenge('Access forbidden.')
