import nobel_catalog

def _record(name,slug,gender,motivation,year="2020"):
    return {"knownName":{"en":name},"gender":gender,
            "birth":{"date":"1950-01-01","place":{"city":{"en":"Example City"}}},
            "wikipedia":{"english":"https://en.wikipedia.org/wiki/"+slug},
            "nobelPrizes":[{"awardYear":year,"category":{"en":"Physics"},"motivation":{"en":motivation},
                            "links":[{"href":f"https://www.nobelprize.org/prizes/physics/{year}/{slug}/facts/"}]}]}

def test_indirect_description_must_be_supported_by_record():
    data={"laureates":[_record("Sample Alpha","alpha","female","measurement of quantum interference"),
                       _record("Sample Beta","beta","male","study of black hole formation"),
                       _record("Sample Gamma","gamma","female","study of crystal structures")]}
    rows=nobel_catalog.select(data,"Which person won the 2020 Nobel Prize in Physics for black hole formation?")
    assert [x.name for x in rows]==["Sample Beta"]
    assert nobel_catalog.select(data,"Who won the 2019 Nobel Prize in Physics?")==[]
    assert len(nobel_catalog.select(data,"Who won the 2020 Nobel Prize in Physics?"))==3
    assert [x.name for x in nobel_catalog.select(data,"Sample Alpha Nobel Prize in physics")]==["Sample Alpha"]

def test_untrusted_record_links_are_not_candidates():
    x=_record("Sample Alpha","alpha","female","quantum interference")
    x["nobelPrizes"][0]["links"][0]["href"]="https://www.nobelprize.org.example/prizes/physics/2020/alpha/facts/"
    assert nobel_catalog.records({"laureates":[x]})==[]
    assert not nobel_catalog._safe_wiki("https://en.wikipedia.org.example/wiki/Alpha")
