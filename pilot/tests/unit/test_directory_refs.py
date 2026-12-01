"""FEAT-76: owner and responsible fields hold references to the directory."""
from src.directory_refs_common import Directory, is_ref

PEOPLE = [
    {"id": "p1", "email": "Alice@medsecure.example", "prenom": "Alice", "nom": "Martin", "statut": "actif"},
    {"id": "p2", "email": "bob@medsecure.example", "prenom": "Bob", "nom": "Durand", "statut": "inactif"},
    {"id": "p3", "email": "carla@medsecure.example", "prenom": "Carla", "nom": "Roy", "statut": "recrutement"},
    {"id": "p4", "email": "dan@medsecure.example", "prenom": "Dan", "nom": "Lee"},
    {"id": "p5", "email": "dan.lee@medsecure.example", "prenom": "Dan", "nom": "Lee"},
]
FUNCTIONS = [{"id": "f1", "nom": "CISO", "members": ["p1", "p2", "p3", "p4", "gone"]},
             {"id": "f2", "nom": "DPO", "members": []}]
D = Directory(PEOPLE, FUNCTIONS)


def test_a_person_reference_resolves_to_the_current_name_and_address():
    assert D.label("pp:p1") == "Alice Martin"
    assert D.emails("pp:p1") == ["alice@medsecure.example"]
    assert D.matches("pp:p1", "ALICE@medsecure.example")


def test_a_function_notifies_its_active_holders_only():
    assert D.label("fn:f1") == "CISO"
    assert D.emails("fn:f1") == ["alice@medsecure.example", "dan@medsecure.example"]
    assert D.matches("fn:f1", "dan@medsecure.example")
    assert not D.matches("fn:f1", "bob@medsecure.example")       # left
    assert D.emails("fn:f2") == []                                 # no holder: nobody


def test_a_reference_that_no_longer_resolves():
    assert D.label("pp:zzz") == "" and D.emails("pp:zzz") == []
    assert D.label("fn:zzz") == "" and D.emails("fn:zzz") == []


def test_older_values_stay_readable_and_notifiable():
    assert D.label("Someone Else") == "Someone Else"
    assert D.emails("someone@else.example") == ["someone@else.example"]
    assert D.emails("Alice Martin") == ["alice@medsecure.example"]
    assert D.emails("Free text") == []


def test_older_values_become_references_when_they_designate_one_person_or_function():
    assert D.to_ref("ALICE@MEDSECURE.EXAMPLE") == "pp:p1"
    assert D.to_ref("alice martin") == "pp:p1"
    assert D.to_ref("Dan Lee") == "Dan Lee"                        # two people share it
    assert D.to_ref("dan.lee@medsecure.example") == "pp:p5"
    assert D.to_ref("ciso") == "fn:f1"
    assert D.to_ref("Unknown") == "Unknown"
    assert D.to_ref("pp:p2") == "pp:p2" and D.to_ref("") == ""
    assert is_ref("fn:f1") and not is_ref("alice@medsecure.example")


def test_an_export_reads_back():
    for v in ("pp:p1", "fn:f1", "Free text"):
        assert D.to_ref(D.export_value(v)) == (v if v != "Free text" else "Free text")
    assert D.export_value("pp:p1") == "Alice@medsecure.example"
