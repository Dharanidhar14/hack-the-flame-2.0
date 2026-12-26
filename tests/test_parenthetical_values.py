import extract

def parse(html):
    d=extract.extract_document_from_html(html,"https://example.org/report")
    return next(s.content for s in d.slices if s.kind=="table")

def test_separate_negative_amounts_preserved_with_exact_period_columns():
    html="""<main><h1>Financial statement</h1><table><thead><tr>
      <th>Expense</th><th>2025</th><th>2024</th><th>2023</th></tr></thead>
      <tbody><tr><td>Operating loss</td><td>(410)</td><td>(194)</td><td>(268)</td></tr>
      <tr><td>Adjustment</td><td>120</td><td>(2)</td><td>0</td></tr></tbody></table>
      <p class="footnote">(2) Other accounting note.</p></main>"""
    out=parse(html)
    assert "Expense | 2025 | 2024 | 2023" in out
    assert "Operating loss | (410) | (194) | (268)" in out
    # A matching footnote label elsewhere does not authorize a cross-period merge.
    assert "Adjustment | 120 | (2) | 0" in out

def test_documented_note_marker_within_same_colspan_still_merges():
    html="""<main><h1>Financial statement</h1><table><thead><tr>
      <th>Line item</th><th colspan="2">2025</th><th colspan="2">2024</th></tr></thead>
      <tbody><tr><td>Equipment</td><td>1,400</td><td>(2)</td><td>1,100</td><td></td></tr>
      <tr><td>Revenue</td><td>4,000</td><td></td><td>3,000</td><td></td></tr></tbody>
      <tfoot><tr><td colspan="5">(2) Includes a lease-related value.</td></tr></tfoot></table></main>"""
    out=parse(html)
    assert "Equipment | 1,400 (2) | 1,100" in out
    assert "Includes a lease-related value" in out

def test_semantic_superscript_markers_are_not_negative_values():
    html="""<main><h1>Financial statement</h1><table><thead><tr>
    <th>Metric</th><th>2025</th><th>Note</th><th>2024</th></tr></thead>
    <tbody><tr><td>Equipment</td><td>900</td><td><sup>(1)</sup></td><td>(180)</td></tr></tbody></table></main>"""
    out=parse(html)
    assert "Equipment | 900 (1) | (180)" in out

def test_duplicate_labels_are_separate_cells_not_a_shared_structural_group():
    html="""<main><h1>Ledger</h1><table><thead><tr>
    <th>Metric</th><th>Actual</th><th>Actual</th></tr></thead><tbody>
    <tr><td>Correction</td><td>90</td><td>(3)</td></tr></tbody>
    <tfoot><tr><td colspan="3">(3) Accounting note.</td></tr></tfoot></table></main>"""
    out=parse(html)
    assert "Correction | 90 | (3)" in out

def test_dense_parenthetical_column_under_broad_colspan_is_not_footnotes():
    html="""<main><h1>Ledger</h1><table><thead><tr>
      <th>Metric</th><th colspan="2">Period 2025</th></tr></thead>
      <tbody><tr><td>Adjustment A</td><td>(50)</td><td>(2)</td></tr>
      <tr><td>Adjustment B</td><td>(80)</td><td>(3)</td></tr></tbody>
      <tfoot><tr><td colspan="3">(2) A note.</td></tr>
      <tr><td colspan="3">(3) Another note.</td></tr></tfoot></table></main>"""
    out=parse(html)
    assert "Adjustment A | (50) | (2)" in out
    assert "Adjustment B | (80) | (3)" in out
