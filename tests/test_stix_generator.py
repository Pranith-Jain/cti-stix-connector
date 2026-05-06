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


def test_create_indicators_uses_correct_patterns(gen):
    iocs = [
        {"value": "192.168.1.100", "type": "ipv4", "risk_score": 75, "confidence": 50, "tags": []},
        {"value": "evil.com", "type": "domain", "risk_score": 80, "confidence": 50, "tags": []},
        {"value": "5d41402abc4b2a76b9719d911017c592", "type": "hash", "risk_score": 70, "confidence": 50, "tags": []},
        {"value": "http://evil.com/p", "type": "url", "risk_score": 90, "confidence": 50, "tags": []},
        {"value": "attacker@evil.com", "type": "email", "risk_score": 60, "confidence": 50, "tags": []},
    ]
    inds = gen.create_indicators(iocs)
    patterns = [i.pattern for i in inds]
    assert "[ipv4-addr:value = '192.168.1.100']" in patterns
    assert "[domain-name:value = 'evil.com']" in patterns
    assert "[file:hashes.MD5 = '5d41402abc4b2a76b9719d911017c592']" in patterns
    assert "[url:value = 'http://evil.com/p']" in patterns
    assert "[email-addr:value = 'attacker@evil.com']" in patterns
    assert all(i.type == "indicator" for i in inds)


def test_create_indicators_picks_hash_algorithm_by_length(gen):
    iocs = [
        {"value": "5d41402abc4b2a76b9719d911017c592", "type": "hash", "risk_score": 70, "confidence": 50, "tags": []},
        {"value": "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d", "type": "hash", "risk_score": 70, "confidence": 50, "tags": []},
        {"value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "type": "hash", "risk_score": 70, "confidence": 50, "tags": []},
    ]
    patterns = [i.pattern for i in gen.create_indicators(iocs)]
    assert any("hashes.MD5" in p for p in patterns)
    assert any("hashes.'SHA-1'" in p for p in patterns)
    assert any("hashes.'SHA-256'" in p for p in patterns)
