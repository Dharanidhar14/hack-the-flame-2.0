import db_catalog as d

def test_public_index_provenance_and_scope():
    pg_html="""<dl>
    <dt>test lock, <a class="indexterm" href="locks.html#abc">Test Locks</a></dt>
    <dt>test lock, <a class="indexterm" href="https://evil.test/docs/current/locks.html">Test Locks</a></dt>
    <dt>test lock, <a class="indexterm" href="../16/locks.html">Old Locks</a></dt>
    <dt>test lock, <a href="unverified.html">Unverified</a></dt>
    </dl>"""
    rows=d.parse("postgresql",pg_html)
    assert {u for u,_,_ in rows}=={"https://www.postgresql.org/docs/current/locks.html"}
    assert d.select("In PostgreSQL how do test locks work?",rows)[0][0]=="https://www.postgresql.org/docs/current/locks.html"
    assert d.product("PostgreSQL 14 test locks") is None
    assert d.product("PostgreSQL and SQLite") is None
    assert d.product("PostgreSQL test locks as of 2023") is None
    assert d.product("SQLite type affinity")=="sqlite"

def test_index_excludes_generic_match_and_preserves_two_topics():
    rows=[
        ("https://www.sqlite.org/one.html","feature alpha","Feature Alpha"),
        ("https://www.sqlite.org/two.html","feature beta","Feature Beta"),
        ("https://www.sqlite.org/generic.html","data types","Data Types")]
    chosen=d.select("Compare SQLite feature alpha and feature beta data types",rows)
    assert {u for u,_,_ in chosen}=={rows[0][0],rows[1][0]}
    assert not d.select("SQLite data types",rows)
