import json
from datetime import date
import patch_catalog as p

def test_latest_semver_differs_from_most_recent_release():
    d=json.dumps([{"version":"v26.1.0","date":"2026-06-01","lts":"L"},
                  {"version":"v24.8.1","date":"2026-07-01","lts":"K"},
                  {"version":"v27.0.0-beta.1","date":"2026-07-02","lts":False},
                  {"version":"v28.0.0","date":"2027-01-01","lts":False}])
    rows=p.parse("node",d);today=date(2026,7,3)
    assert p.pick(rows,p.intent("latest stable Node.js version",today)).number=="26.1.0"
    assert p.pick(rows,p.intent("most recent release of Node.js",today)).number=="24.8.1"
    assert p.pick(rows,p.intent("latest Node.js 24.x patch release",today)).number=="24.8.1"

def test_lts_family_and_cutoff():
    d=json.dumps([{"version":"v26.0.0","date":"2026-01-01","lts":False},
                  {"version":"v24.3.2","date":"2026-01-02","lts":"K"},
                  {"version":"v24.3.1","date":"2025-12-20","lts":"K"}])
    rows=p.parse("node",d)
    sel=p.intent("latest Node.js LTS release before January 2, 2026",date(2026,7,1))
    assert p.pick(rows,sel).number=="24.3.1"

def test_do_not_claim_older_linked_version_if_latest_has_no_doc():
    rows=p.parse("sqlite",'<table><tr><td>2026-07-01</td><td>3.56.1</td></tr><tr><td>2026-06-01</td><td><a href="releaselog/3_56_0.html">3.56.0</a></td></tr></table>')
    assert p.pick(rows,p.intent("latest stable SQLite version",date(2026,7,2))) is None

def test_scope_and_future_abstain():
    for q in ("Python 3.12.0 initial release","latest Python release as of 2035-01-01","latest Python and Ruby release","latest Node.js security release","latest stable Python 3.12.3 release","latest alpha Node.js release","latest Python release before 2025"):
        assert p.intent(q,date(2026,7,1)) is None

def test_literal_source_proof_and_conflicting_title():
    u="https://www.python.org/downloads/release/python-3133/"
    body="<h1>Python 3.13.3</h1><p>Release date: Apr. 8, 2025</p><h1>Third maintenance release of Python 3.13</h1>"
    out=p.proof(u,body)
    assert out.version=="3.13.3" and out.stamp==date(2025,4,8)
    assert p.proof(u,body.replace("Python 3.13.3","Python 3.13.4")) is None
    assert p.proof(u,body.replace("Apr. 8, 2025","Apr. 8, 2035")) is None
    assert p.proof("https://evil.example/downloads/release/python-3133/",body) is None

def test_ruby_and_sqlite_exact_release_page_and_spoofed_link():
    row='<table><tr><td>Ruby 4.0.2</td><td>2026-03-05</td><td>download</td><td><a href="https://evil.example/en/news/2026/03/05/ruby-4-0-2-released/">more</a></td></tr></table>'
    assert p.pick(p.parse("ruby",row),p.intent("latest stable Ruby version",date(2026,7,1))) is None
    sqlite=p.proof("https://www.sqlite.org/releaselog/3_50_4.html","<h2>SQLite Release 3.50.4 On 2025-07-30</h2>")
    assert sqlite.stamp==date(2025,7,30)
