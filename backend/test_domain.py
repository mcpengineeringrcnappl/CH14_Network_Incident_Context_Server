"""Chapter 14 domain acceptance checks."""
import copy
import jsonschema
import pytest
from companion.config import PROFILE, domain
from companion.policy import DomainError


def record_fixture():
    return {**PROFILE["records"][0], "version": 1, "source": "sandbox://fixture", "observed_at": "2026-11-10"}


def test_capabilities_have_distinct_typed_domain_results():
    record = record_fixture()
    results = {}
    for descriptor in PROFILE["capabilities"]:
        handler, _ = domain.CAPABILITIES[descriptor["name"]]
        results[descriptor["name"]] = handler(record, descriptor["example_parameters"])
    assert results["alarm_lookup"].alarms[0].id == "AL-101"
    assert results["topology_resource"].nodes == ["access", "core", "edge-router"]
    assert len(results["change_correlation"].correlations) == 1
    assert results["change_correlation"].correlations[0].alarm_id == "AL-101"
    assert results["change_correlation"].correlations[0].change_ids == ["CHG-201"]
    assert results["diagnostic_tool"].status == "change-associated"
    assert results["health_and_metrics"].topology_link_count == 2
    assert len({type(result) for result in results.values()}) == len(PROFILE["capabilities"])
    assert domain.change_correlation(record, {}).window_minutes == 15


def test_alarm_filter_and_correlation_window_change_results():
    record = record_fixture()
    alarm = domain.alarm_lookup(record, {"alarm_id": "missing"})
    narrow = domain.change_correlation(record, {"window_minutes": 1})
    assert alarm.alarms == []
    assert narrow.correlations == []


def test_capability_schemas_reject_undeclared_inputs():
    for descriptor in PROFILE["capabilities"]:
        jsonschema.validate(descriptor["example_parameters"], descriptor["parameter_schema"])
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate({"unexpected_authority": True}, descriptor["parameter_schema"])


def test_network_context_contract_rejects_malformed_domain_data():
    record = copy.deepcopy(record_fixture())
    record["data"]["alarms"][0]["minute"] = "unknown"
    with pytest.raises(DomainError, match="typed contract"):
        domain.alarm_lookup(record, {"alarm_id": ""})


def test_all_domain_entities_and_capabilities_are_declared():
    assert PROFILE["chapter"] == 14
    assert len(PROFILE["entities"]) >= 4
    assert len(PROFILE["capabilities"]) == 5
    jsonschema.validate(PROFILE["records"][0]["data"], PROFILE["record_schema"])
