"""Typed, read-only network incident capabilities for synthetic fixtures."""

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from companion.policy import DomainError


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Alarm(Contract):
    id: str
    element: str
    minute: int


class Change(Contract):
    id: str
    element: str
    minute: int


class Link(Contract):
    source: str = Field(alias="from")
    target: str = Field(alias="to")


class NetworkData(Contract):
    alarms: list[Alarm]
    changes: list[Change]
    topology: list[Link]


class Correlation(Contract):
    alarm_id: str
    change_ids: list[str]


class CapabilityResult(Contract):
    source: str
    observed_at: str
    limitation: str = "Synthetic network context; no live telemetry or network operation."


class AlarmLookupResult(CapabilityResult):
    summary: str
    alarms: list[Alarm]


class TopologyResult(CapabilityResult):
    summary: str
    nodes: list[str]
    links: list[Link]


class ChangeCorrelationResult(CapabilityResult):
    summary: str
    window_minutes: int
    correlations: list[Correlation]


class DiagnosticResult(CapabilityResult):
    summary: str
    status: str
    alarm_count: int
    correlated_change_count: int


class HealthMetricsResult(CapabilityResult):
    summary: str
    status: str
    alarm_count: int
    change_count: int
    topology_link_count: int | None


def validated_data(record):
    try:
        return NetworkData.model_validate(record["data"])
    except (KeyError, ValidationError) as error:
        raise DomainError("invalid_network_context", "Network context failed its typed contract.", 502) from error


def alarm_lookup(record, parameters):
    data = validated_data(record)
    alarm_id = parameters.get("alarm_id", "")
    alarms = [item for item in data.alarms if not alarm_id or item.id == alarm_id]
    return AlarmLookupResult(summary=f"Retrieved {len(alarms)} matching synthetic alarm(s).", alarms=alarms,
                             source=record["source"], observed_at=record["observed_at"])


def topology_resource(record, parameters):
    data = validated_data(record)
    nodes = sorted({node for link in data.topology for node in (link.source, link.target)})
    return TopologyResult(summary=f"Retrieved {len(nodes)} topology node(s) and {len(data.topology)} link(s).",
                          nodes=nodes, links=data.topology, source=record["source"], observed_at=record["observed_at"])


def change_correlation(record, parameters):
    data = validated_data(record)
    window = parameters.get("window_minutes", 15)
    correlations = []
    for alarm in data.alarms:
        matches = [change for change in data.changes
                   if change.element == alarm.element and abs(change.minute - alarm.minute) <= window]
        if matches:
            correlations.append(Correlation(alarm_id=alarm.id, change_ids=[item.id for item in matches]))
    return ChangeCorrelationResult(summary=f"Found {len(correlations)} alarm/change correlation(s) within {window} minute(s).",
                                   window_minutes=window, correlations=correlations,
                                   source=record["source"], observed_at=record["observed_at"])


def diagnostic_tool(record, parameters):
    data = validated_data(record)
    correlations = change_correlation(record, {"window_minutes": parameters.get("window_minutes", 15)})
    status = "change-associated" if correlations.correlations else "degraded" if data.alarms else "healthy"
    return DiagnosticResult(summary=f"Synthetic incident context is {status}.", status=status,
                            alarm_count=len(data.alarms), correlated_change_count=len(correlations.correlations),
                            source=record["source"], observed_at=record["observed_at"])


def health_and_metrics(record, parameters):
    data = validated_data(record)
    include_topology = parameters.get("include_topology", True)
    status = "degraded" if data.alarms else "healthy"
    return HealthMetricsResult(summary=f"Synthetic network health is {status}.", status=status,
                               alarm_count=len(data.alarms), change_count=len(data.changes),
                               topology_link_count=len(data.topology) if include_topology else None,
                               source=record["source"], observed_at=record["observed_at"])


CAPABILITIES = {
    "alarm_lookup": (alarm_lookup, AlarmLookupResult),
    "topology_resource": (topology_resource, TopologyResult),
    "change_correlation": (change_correlation, ChangeCorrelationResult),
    "diagnostic_tool": (diagnostic_tool, DiagnosticResult),
    "health_and_metrics": (health_and_metrics, HealthMetricsResult),
}


def evaluate_capability(record, capability, parameters):
    if capability not in CAPABILITIES:
        raise DomainError("unknown_capability", "Unknown network incident capability.", 404)
    handler, _ = CAPABILITIES[capability]
    output = handler(record, parameters)
    return {"allowed": True, "summary": output.summary, "facts": output.model_dump(mode="json"), "proposed_patch": {}}


def evaluate(record, parameters):
    return evaluate_capability(record, "diagnostic_tool", parameters)
