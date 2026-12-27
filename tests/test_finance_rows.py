from types import SimpleNamespace as NS
import finance_rows, extract

URL="https://www.sec.gov/Archives/edgar/data/123/000000012324000001/issuer-20231231.htm"
Q="Issuer 2023 10-K total assets for December 31, 2023 and December 31, 2022 in USD millions"
def item(label="Total Assets",numbers=("$70,857","$71,124"),units="In millions",years=("2023","2022"),sid="table--r2"):
    text=f"### Statement\n({units})\n | December 31, {years[0]} | December 31, {years[1]}\n--- | --- | ---\n{label} | {numbers[0]} | {numbers[1]}"
    sl=extract.SliceData(sid,"table","Statement",text,extract.estimate_tokens(text))
    return NS(item=sl)
def doc(url=URL):return NS(url=url,xbrl_alternate=False)

def test_exact_printed_row_beats_unrelated_asset_table():
    decoy=item("Total Average Revenue",("$34,000","$35,000"),sid="decoy--r2")
    exact=item()
    assert finance_rows.select(doc(),Q,[decoy,exact]) is exact

def test_wrong_period_units_or_source_cannot_win():
    assert finance_rows.select(doc(),Q,[item(years=("2024","2022"))]) is None
    assert finance_rows.select(doc(),Q,[item(units="In thousands")]) is None
    assert finance_rows.select(doc(URL.replace("www.sec.gov","www.sec.gov.example")),Q,[item()]) is None
    assert finance_rows.select(doc(),Q.replace("total assets","total assets and total liabilities"),[item()]) is None

def test_conflicting_equally_specific_printed_rows_stay_ambiguous():
    a=item()
    b=item(numbers=("$99","$100"),sid="other--r8")
    assert finance_rows.select(doc(),Q,[a,b]) is None
