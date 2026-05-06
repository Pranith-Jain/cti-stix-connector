import pytest

from src.stix_generator import STIXGenerator


@pytest.fixture
def threat_data():
    return {
        "campaign_name": "Operation ShadowByte",
        "date": "2024-01-15",
        "description": "Financial sector targeted by APT group",
        "intrusion_set": {
            "name": "APT-ShadowByte",
            "aliases": ["ShadowByte", "FinancialHunter"],
            "motivation": "Financial gain",
        },
        "ttps": [
            {"technique": "T1566.001", "name": "Spear-phishing Attachment"},
            {"technique": "T1071.001", "name": "Web Protocols"},
        ],
    }


@pytest.fixture
def gen():
    return STIXGenerator(config={})


def test_create_intrusion_set_has_name_and_aliases(gen, threat_data):
    obj = gen.create_intrusion_set(threat_data)
    assert obj.type == "intrusion-set"
    assert obj.name == "APT-ShadowByte"
    assert "ShadowByte" in obj.aliases


def test_create_campaign_has_name(gen, threat_data):
    obj = gen.create_campaign(threat_data)
    assert obj.type == "campaign"
    assert obj.name == "Operation ShadowByte"


def test_create_attack_patterns_one_per_ttp(gen, threat_data):
    patterns = gen.create_attack_patterns(threat_data["ttps"])
    assert len(patterns) == 2
    techniques = {p.external_references[0]["external_id"] for p in patterns}
    assert techniques == {"T1566.001", "T1071.001"}
    assert all(p.type == "attack-pattern" for p in patterns)
