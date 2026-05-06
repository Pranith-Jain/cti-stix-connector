from dateutil import parser as date_parser
from stix2 import (
    AttackPattern,
    Bundle,
    Campaign,
    ExternalReference,
    Indicator,
    IntrusionSet,
    Relationship,
)


class STIXGenerator:
    def __init__(self, config: dict | None = None):
        self.config = config or {}

    def create_intrusion_set(self, data: dict) -> IntrusionSet:
        intr = data.get("intrusion_set", {})
        kwargs = {
            "name": intr.get("name", "Unknown"),
            "aliases": intr.get("aliases", []) or None,
        }
        if intr.get("motivation"):
            kwargs["primary_motivation"] = intr["motivation"]
        return IntrusionSet(**{k: v for k, v in kwargs.items() if v is not None})

    def create_campaign(self, data: dict) -> Campaign:
        first_seen = None
        if data.get("date"):
            first_seen = date_parser.parse(data["date"])
        kwargs = {
            "name": data.get("campaign_name", "Unnamed Campaign"),
            "description": data.get("description"),
            "first_seen": first_seen,
        }
        return Campaign(**{k: v for k, v in kwargs.items() if v is not None})

    def create_attack_patterns(self, ttps: list[dict]) -> list[AttackPattern]:
        patterns = []
        for t in ttps:
            ref = ExternalReference(
                source_name="mitre-attack",
                external_id=t["technique"],
            )
            patterns.append(AttackPattern(name=t["name"], external_references=[ref]))
        return patterns
