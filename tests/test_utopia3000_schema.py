import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "digital-megaknowledge" / "schemas" / "utopia3000-observation-v1.schema.json"
SEED_PATH = ROOT / "digital-megaknowledge" / "fixtures" / "utopia3000-world-seed-v1.json"


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def valid_observation():
    return {
        "record_id": "obs:weather:001",
        "world_id": "utopia3000",
        "world_epoch": "01101983",
        "entity_id": "site:mauritius:001",
        "field_path": "weather.temperature",
        "value": 27.5,
        "unit": "Cel",
        "data_class": "observed",
        "source_id": "public-weather-adapter",
        "source_uri": "https://example.invalid/observations/001",
        "observed_at": "2026-12-23T00:00:00Z",
        "received_at": "2026-12-23T00:00:01Z",
        "valid_from": None,
        "valid_to": None,
        "sequence": 1,
        "prev_root": "0" * 64,
        "event_id": "event-000000000001",
        "nonce": "nonce-000000000001",
        "actor_key_id": "weather-adapter-key-1",
        "signature": "test-signature-not-for-production",
        "content_hash": "1" * 64,
        "schema_version": "1.0.0",
        "encoding_profile": "protocol-defined-v1",
        "confidence": 0.98,
        "uncertainty": 0.2,
        "quality_flags": [],
        "freshness": "fresh",
        "privacy_class": "public",
        "retention_policy": "public-telemetry-30d",
        "authorization_policy": "read-only-public-feed",
        "transform_id": "temperature-normalizer",
        "transform_version": "1.0.0",
        "derivation_proof_ref": None,
        "ingest_status": "validated",
        "verification_status": "verified",
        "replication_status": "local_only",
    }


def test_utopia3000_observation_schema_is_valid_json_schema():
    schema = load_json(SCHEMA_PATH)
    Draft202012Validator.check_schema(schema)


def test_valid_observation_envelope_passes_schema():
    schema = load_json(SCHEMA_PATH)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    assert list(validator.iter_errors(valid_observation())) == []


def test_invalid_epoch_and_confidence_are_rejected():
    schema = load_json(SCHEMA_PATH)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    observation = valid_observation()
    observation["world_epoch"] = "wrong-epoch"
    observation["confidence"] = 1.5
    errors = list(validator.iter_errors(observation))
    assert len(errors) >= 2


def test_world_seed_is_structurally_consistent_and_not_live_data():
    seed = load_json(SEED_PATH)
    assert seed["world_id"] == "utopia3000"
    assert seed["world_epoch"] == "01101983"
    assert seed["status"] == "seeded_not_live"
    assert seed["simulation"]["scale_factor_linear"] == 1.2
    assert seed["simulation"]["area_factor"] == 1.44
    assert seed["simulation"]["volume_factor"] == 1.728
    assert seed["population_status"]["live_feeds_connected"] == 0
    ids = [entity["id"] for entity in seed["entities"]]
    assert len(ids) == len(set(ids))
    assert len(seed["laws"]) == 10
    assert all(entity["status"] == "seeded_not_live" for entity in seed["entities"])
    assert seed["safety"]["physical_actions_disabled"] is True
