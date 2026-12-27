import search

def _page(symbol,signature,definition,url):
    html=f'<html><main><h1>{symbol} #</h1><dl><dt id="{symbol}">{signature}</dt><dd><p>{definition}</p></dd></dl></main></html>'
    p=search.read_page(html,symbol)
    p.final_url=url
    return p

def test_module_prefix_may_be_omitted_only_with_exact_id_and_title(monkeypatch):
    monkeypatch.setenv("TRUSTSEARCH_CATALOG_DEFINITION_PAIR","1")
    u="https://pandas.pydata.org/docs/reference/api/pandas.DataFrame.sample.html"
    p=_page("pandas.DataFrame.sample","DataFrame.sample(n=None)","Return a random sample of items.",u)
    assert p.catalog_symbol=="pandas.DataFrame.sample"
    bad=_page("pandas.DataFrame.sample","OtherFrame.sample(n=None)","Return a random sample of items.",u)
    assert not bad.catalog_symbol

def test_generic_pair_requires_two_verified_own_definitions(monkeypatch):
    monkeypatch.setenv("TRUSTSEARCH_CATALOG_DEFINITION_PAIR","1")
    names=["pandas.DataFrame.sample","pandas.DataFrame.copy"]
    urls=[f"https://pandas.pydata.org/docs/reference/api/{n}.html" for n in names]
    leads=[search.Candidate(u,n) for u,n in zip(urls,names)]
    pages=[_page(names[0],"DataFrame.sample(n=None)","Return a random sample of items.",urls[0]),
           _page(names[1],"DataFrame.copy(deep=True)","Make a copy of this object and its data.",urls[1])]
    cat=dict(zip(urls,names))
    q=f"Compare {names[0]} and {names[1]}. What does each do?"
    assert len(search._catalog_definition_results(q,set(),None,cat,leads,pages))==2
    assert not search._catalog_definition_results(q+" with axis=1",set(),None,cat,leads,pages)
    assert not search._catalog_definition_results(q,{"engineer"},None,cat,leads,pages)
    assert not search._catalog_definition_results(q,set(),1,cat,leads,pages)
    pages[1].catalog_symbol=""
    assert not search._catalog_definition_results(q,set(),None,cat,leads,pages)

def test_generated_candidate_is_only_for_generic_exact_scipy_pair():
    import api_catalog
    names=("scipy.linalg.solve","scipy.linalg.lstsq")
    q=f"Compare {names[0]} and {names[1]}. What does each do?"
    assert len(api_catalog.generated_definition_pair(q,names))==2
    assert not api_catalog.generated_definition_pair(q+" with axis=1",names)
    assert not api_catalog.generated_definition_pair("Compare pandas.Series.mean and pandas.Series.median",("pandas.Series.mean","pandas.Series.median"))

def test_generic_catalog_exact_anchor_wins_over_title_navigation(monkeypatch):
    import extract
    monkeypatch.setenv("TRUSTSEARCH_CATALOG_DEFINITION_PAIR","1")
    monkeypatch.setenv("TRUSTSEARCH_SHARED_PIPELINE","1")
    url="https://pandas.pydata.org/docs/reference/api/pandas.Series.example.html"
    html='<html><main><h1>pandas.Series.example</h1><p>On this page</p><dl><dt id="pandas.Series.example">Series.example(axis=0)</dt><dd><p>Return the selected measurement from all available values along the requested axis.</p></dd></dl></main></html>'
    doc=extract.extract_document_from_html(html,url)
    q="Compare pandas.Series.other and pandas.Series.example. What does each do?"
    _, selected=extract.select_source_evidence(doc,q)
    assert selected[0].item.anchor=="pandas.Series.example"
    assert "selected measurement" in selected[0].item.content
