"""Tier 3: incidentele existente se citesc filtrat. soc-incidents contine mii de integrity_alert;
fara filtru, incidentele nu erau citite si scrierea incerca sa le creeze din nou (409 la fiecare ora)."""
from elasticlab.tier3 import incidents as I

INC = {"incident_id": "a" * 32, "chain_ids": ["c1", "c2"], "status": "open"}


class FakeES:
    def __init__(self, docs):
        self.docs, self.calls = docs, []

    def search(self, index, size, query, seq_no_primary_term=False, track_total_hits=False, **k):
        self.calls.append(query)
        flt = query["bool"]["filter"][0]["exists"]["field"]
        neg = query["bool"]["must_not"][0]["exists"]["field"]
        hits = [d for d in self.docs if flt in d and neg not in d]
        return {"hits": {"total": {"value": len(hits)},
                         "hits": [{"_source": d, "_seq_no": i, "_primary_term": 1} for i, d in enumerate(hits[:size])]}}


def test_doar_incidentele_nu_alertele_de_integritate():
    docs = [{"type": "integrity_alert", "kind": "x"}] * 5000 + [{"type": "hunt_request"}, INC]
    out = I.fetch_existing(FakeES(docs))
    assert [d["incident_id"] for d in out] == [INC["incident_id"]]
    assert out[0]["_seq_no"] == 0 and out[0]["_primary_term"] == 1


def test_trunchierea_se_anunta(capsys, monkeypatch):
    monkeypatch.setattr(I, "EXISTING_MAX", 2)
    docs = [dict(INC, incident_id=f"{i:032x}") for i in range(3)]
    assert len(I.fetch_existing(FakeES(docs))) == 2
    assert "3 incidente in index, citite 2" in capsys.readouterr().out


def test_indexul_lipsa_lista_goala():
    class Bad:
        def search(self, **k):
            raise RuntimeError("index_not_found")
    assert I.fetch_existing(Bad()) == []
