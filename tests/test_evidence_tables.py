"""Lossless financial and nested table evidence, including cold opens."""

import json
from pathlib import Path

import extract


FIXTURES = Path(__file__).resolve().parents[1] / "eval" / "fixtures"
URL = "https://ledger.example/report"


def inspect_html(monkeypatch, html, query):
    # Reparse on every call so the slice ID alone must reconstruct the content.
    def load(url, **kwargs):
        return extract.extract_document_from_html(html, url)

    monkeypatch.setattr(extract, "_load_document", load)
    result = extract.inspect_page({"contract": "agent-search/1", "url": URL, "query": query})
    assert result["outline"]
    return result["outline"]


def cold_open(item):
    response = extract.open_slice({"contract": "agent-search/1", "url": URL, "slice_id": item["slice_id"]})
    assert response["slice_id"] == item["slice_id"]
    assert extract.estimate_tokens(response["content"]) == item["tokens"]
    return response["content"]


def fixture_case(number):
    case = json.loads((FIXTURES / "cases.json").read_text(encoding="utf-8"))[number - 1]
    return case, (FIXTURES / case["html_file"]).read_text(encoding="utf-8")


def test_signed_amounts_and_footnote_recall(monkeypatch):
    case, html = fixture_case(1)
    note = "Footnote 1: Amounts in parentheses represent losses or expenses."
    facts = [*case["required"], note]
    outline = inspect_html(monkeypatch, html, case["query"])
    content = cold_open(outline[0])
    assert sum(fact in content for fact in facts) == len(facts) == 7
    assert content.count(note) == 1
    assert "(in millions, except per-share amounts)" in content
    assert "Line Item | FY2023 | FY2024" in content
    assert "Operating income (loss) | ($412) | $1,290" in content
    assert "Other operating schedule line" not in content
    by_note = inspect_html(monkeypatch, html, "Footnote 1 parentheses and losses")
    assert note in cold_open(by_note[0])


def test_nested_first_open_has_intact_tables(monkeypatch):
    case, html = fixture_case(4)
    outline = inspect_html(monkeypatch, html, case["query"])
    content = cold_open(outline[0])
    assert "Division | FY2024 Margin" in content
    assert "Cloud Platform | 34.6%" in content
    assert "Sub-Region | FY2024 Margin | ARR ($M)" in content
    assert "APAC Core | 31.2% | $640" in content
    assert "EU Sovereign | 38.4% | $890" in content
    assert content.count("$640") == 1
    assert "Enterprise Support" not in content
    assert len(outline) == 1


def test_unrelated_nested_tables_and_distinct_units(monkeypatch):
    html = """
    <main><h1>Sales</h1><p>(In millions)</p>
    <table id="sales"><tr><th>Product</th><th>2025</th><th>Details</th></tr>
    <tr><td>Harbor</td><td>($80)</td><td>
    <table id="harbor"><caption>Harbor orders</caption>
    <tr><th>Region</th><th>Units (thousands)</th></tr>
    <tr><td>Western</td><td>61</td></tr></table></td></tr>
    <tr><td>Airport</td><td>$47</td><td>
    <table id="airport"><tr><th>Region</th><th>Units (thousands)</th></tr>
    <tr><td>Western</td><td>999</td></tr></table></td></tr></table></main>"""
    item = inspect_html(monkeypatch, html, "Harbor 2025 and Western orders")[0]
    first = cold_open(item)
    assert "(In millions)" in first and "Harbor | ($80)" in first
    assert "Region | Units (thousands)" in first and "Western | 61" in first
    assert "999" not in first and "Airport" not in first
    bad = extract.open_slice({"url": URL, "slice_id": "sales--r1+airport--r1"})
    assert bad["error"]["code"] == "not_found"


def test_complete_bounded_first_open(monkeypatch):
    case, html = fixture_case(8)
    outline = inspect_html(monkeypatch, html, case["query"])
    assert len(outline) == 1 and outline[0]["tokens"] <= 900
    content = cold_open(outline[0])
    for i in range(1, 21):
        assert any(line.startswith(f"Plant Unit-{i:02d} | ") and line.endswith(f" | {50+i} MW")
                   for line in content.splitlines())
    assert "Warehouse" not in content


def test_continuations_preserve_all_rows_and_context(monkeypatch):
    rows = "".join(f"<tr><td>Amber battery {i}</td><td>Grid storage facility at site {i} "
                   f"with independent metering and emergency dispatch</td><td>{i} MW</td></tr>"
                   for i in range(1, 62))
    html = (f"<main><h1>Grid</h1><table><tr><th>Asset</th><th>Site</th><th>Capacity</th></tr>"
            f"{rows}</table><p>Footnote 2: Capacity excludes reserve power.</p></main>")
    outline = inspect_html(monkeypatch, html, "Amber battery capacity")
    assert len(outline) >= 2
    combined = []
    for n, item in enumerate(outline, 1):
        assert f"{n}/{len(outline)}" in item["title"]
        assert n == 1 or "Continued" in item["title"]
        assert item["tokens"] <= 900 and len(item["slice_id"]) <= 200
        text = cold_open(item)
        assert "Asset | Site | Capacity" in text and "Capacity excludes reserve power." in text
        combined.extend(line for line in text.splitlines() if line.startswith("Amber battery "))
    assert len(combined) == 61
    for i in range(1, 62):
        assert any(line.startswith(f"Amber battery {i} | ") and line.endswith(f" | {i} MW") for line in combined)


def test_ordinary_small_table_stays_single(monkeypatch):
    html = "<table><tr><th>Stock</th><th>Count</th></tr><tr><td>Ink</td><td>86</td></tr></table>"
    outline = inspect_html(monkeypatch, html, "Ink count")
    assert len(outline) == 1 and "--r" not in outline[0]["slice_id"]
    assert cold_open(outline[0]).count("Ink | 86") == 1


def test_parent_and_child_fit_separately(monkeypatch):
    detail = "operations " * 180
    html = f"""<main><h1>Plant accounts</h1>
    <table id="district"><tr><th>Plant</th><th>Income ($M)</th><th>Detail</th></tr>
    <tr><td>Hilltop</td><td>($63)</td><td>{detail}
    <table id="lines"><tr><th>Line</th><th>Output (kg)</th><th>Condition</th></tr>
    <tr><td>Forging</td><td>14,250</td><td>{detail}</td></tr>
    </table></td></tr></table></main>"""
    outline = inspect_html(monkeypatch, html, "Hilltop income and Forging output")
    assert len(outline) == 2
    assert "1/2" in outline[0]["title"] and "Continued 2/2" in outline[1]["title"]
    assert all(item["tokens"] <= 900 for item in outline)
    parent, child = map(cold_open, outline)
    assert "Income ($M)" in parent and "Hilltop | ($63)" in parent
    assert "Output (kg)" in child and "Forging | 14,250" in child
    assert parent.count("operations") == child.count("operations") == 180
