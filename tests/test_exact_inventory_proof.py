import python_current_catalog as cat
import extract

URL="https://docs.python.org/3/library/example.html"
HTML="""<main><h1>Example module</h1><dl><dt id="example.Feature.apply">example.Feature.apply(value)</dt><dd><p>Apply the feature to the value.</p><p>The supplied value remains unchanged when an exception is raised.</p></dd></dl></main>"""

def test_exact_inventory_proof_matches_real_selected_anchor(monkeypatch):
    import shared_pipeline
    from types import SimpleNamespace
    doc=extract.extract_document_from_html(HTML, URL)
    item=next(x for x in doc.slices if x.anchor=="example.Feature.apply")
    monkeypatch.setattr(shared_pipeline,"verify",lambda *a:SimpleNamespace(doc=doc,slice_id=item.slice_id))
    p=cat.verified_first_definition(URL,"example.Feature.apply",HTML,"When does Feature.apply leave the value unchanged?")
    assert p and "value remains unchanged" in p[1]
    assert cat.verified_first_definition(URL,"example.Other.apply",HTML,"When does Other.apply leave the value unchanged?") is None
    assert cat.verified_first_definition(URL,"example.Feature.apply",HTML,"What is unrelated computation?") is None
    assert cat.verified_first_definition("https://example.com/library/example.html","example.Feature.apply",HTML,"When does Feature.apply leave the value unchanged?") is None

def test_missing_explicit_identifier_does_not_substitute_other_evidence(monkeypatch):
    import shared_pipeline
    from types import SimpleNamespace
    doc=extract.extract_document_from_html(HTML,URL)
    item=next(x for x in doc.slices if x.anchor=="example.Feature.apply")
    monkeypatch.setattr(shared_pipeline,"verify",lambda *a:SimpleNamespace(doc=doc,slice_id=item.slice_id))
    assert cat.verified_first_definition(URL,"example.Feature.apply",HTML,"When does Feature.apply leave the value unchanged and raise InvalidOperation?") is None
