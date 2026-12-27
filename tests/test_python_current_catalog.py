import zlib
import extract
import python_current_catalog as c
from python_inventory import Entry

def inventory(rows):
    return b"# Sphinx inventory version 2\n# Project: Python\n# Version: 3.15\n# The remainder of this file is compressed using zlib.\n"+zlib.compress("\n".join(rows).encode())

def test_parse_current_and_exact_qualified():
    entries=c.parse(inventory([
        "orchid.Engine.start py:method 1 library/orchid.html#$ -",
        "orchid.Engine.stop py:method 1 library/orchid.html#$ -",
        "bad.Engine.start py:method 1 https://evil.example/doc.html -",
    ]))
    assert len(entries)==2
    assert c.select("How does orchid.Engine.start work?",entries)[0].page=="library/orchid.html"
    assert c.select("Python 3.12 orchid.Engine.start",entries)==[]

def test_same_component_is_not_two_identifiers():
    entries=[Entry("metadata.Module.metadata","py:method","library/metadata.html")]
    assert c.select("How is file metadata preserved?",entries)==[]

def test_ambiguous_exact_class_member_returns_both_leads():
    entries=[Entry("orchid.Queue.join","py:method","library/orchid.html"),
             Entry("lily.Queue.join","py:method","library/lily.html")]
    assert {e.page for e in c.select("When does Queue join finish?",entries)}=={"library/orchid.html","library/lily.html"}
    assert c.select("When does a queue join finish?",entries)==[]

def test_exact_class_definition_beats_factory(monkeypatch):
    monkeypatch.setenv("TRUSTSEARCH_PYTHON_CURRENT_CATALOG","1")
    u="https://docs.python.org/3/library/example.html"
    html="""<h1>Example</h1><dl><dt id="example.make_net">make_net(strict=True)</dt>
    <dd><p>Returns an ExactNetwork based on the input. The strict argument is passed to ExactNetwork.</p></dd>
    <dt id="example.ExactNetwork">class ExactNetwork(strict=True)</dt>
    <dd><p>When strict is True, invalid prefixes raise ValueError. When strict is False, host bits are masked out.</p></dd></dl>"""
    d=extract.extract_document_from_html(html,u)
    _,s=extract.select_source_evidence(d,"What does ExactNetwork do when strict is true or false?")
    assert s[0].item.anchor=="example.ExactNetwork"
    assert "ValueError" in s[0].item.content

def test_other_explicit_language_does_not_redirect():
    entries=[Entry("orchid.Widget.make_item","py:method","library/orchid.html")]
    assert c.select("How to call Widget.make_item in JavaScript?",entries)==[]

def test_named_exception_and_named_method_do_not_displace_primary_evidence(monkeypatch):
    monkeypatch.setenv("TRUSTSEARCH_PYTHON_CURRENT_CATALOG","1")
    u="https://docs.python.org/3/library/example.html"
    html="""<h1>Example</h1><dl><dt id="example.TaskStack">class TaskStack()</dt><dd><p>Task stack overview.</p></dd>
    <dt id="example.TaskStack.callback">callback()</dt><dd><p>Callbacks cannot suppress exceptions and return an error.</p></dd>
    <dt id="example.InvalidState">class InvalidState()</dt><dd><p>The invalid state exception is raised for an error.</p></dd></dl>"""
    d=extract.extract_document_from_html(html,u)
    q="Can TaskStack callback suppress exceptions?"
    r=extract._evidence(d.slices,q)
    assert c.exact_class_slice(d,q,r,extract._has_injection) is None
    q="What does callback do when it signals InvalidState?"
    r=extract._evidence(d.slices,q)
    assert c.exact_class_slice(d,q,r,extract._has_injection) is None
