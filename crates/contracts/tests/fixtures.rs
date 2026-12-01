use std::{fs, path::PathBuf};

use nelomai_contracts::{
    allows_new_connection_intent_operation, BindPeerRequest, Bootstrap, ConnectionIntentCapability,
    ConnectionIntentCapabilityResponse, ConnectionOperationResponse, ConnectionStartRequest,
    ConnectionStartResponse, EgressMode, ErrorPayload, HealthProbeKind, OperationReconcileRequest,
    OperationReconcileResponse, OperationState, PeerBindingResponse, PeerOptions, ProbeResults,
    RedundantCandidateCommitRequest, RedundantRoleRequest, RedundantRoleResponse,
    RedundantSessionResponse, RedundantStandbyAcquireRequest, RedundantStandbyAcquireResponse,
    RedundantStandbyReleaseRequest, RedundantStopRequest, ServerCandidatesResponse,
    ServerSelectionRequest, SplitTunnelApplyResult, SplitTunnelApplyStatus, SplitTunnelMode,
    SplitTunnelPolicy, SplitTunnelRevision, SplitTunnelSettingsUpdate, TransportProtocol,
    UpdateManifest,
};
use serde::de::DeserializeOwned;
use serde_json::Value;

fn contracts_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts")
}

#[test]
fn automatic_binding_update_preserves_exact_binding_identity() {
    let mut value: Value = serde_json::from_str(&fixture("valid/bind-peer-request.json")).unwrap();
    value["expected_binding_id"] = "42".into();
    assert!(schema_is_valid("bind-peer-request.schema.json", &value));
    let request: BindPeerRequest = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(request).unwrap(), value);
}

fn fixture(name: &str) -> String {
    fs::read_to_string(contracts_root().join("fixtures").join(name)).unwrap()
}

fn schema(name: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(contracts_root().join("schemas").join(name)).unwrap())
        .unwrap()
}

fn schema_is_valid(schema_name: &str, value: &Value) -> bool {
    let common = jsonschema::Resource::from_contents(schema("common.schema.json")).unwrap();
    let validator = jsonschema::options()
        .with_resource(
            "https://nelomai.ru/schemas/client/v1/common.schema.json",
            common,
        )
        .build(&schema(schema_name))
        .unwrap();
    validator.is_valid(value)
}

fn check<T: DeserializeOwned>(fixture_name: &str, schema_name: &str) {
    let raw = fixture(fixture_name);
    let value: Value = serde_json::from_str(&raw).unwrap();
    assert!(
        schema_is_valid(schema_name, &value),
        "{fixture_name} failed schema"
    );
    serde_json::from_str::<T>(&raw).unwrap();
}

#[test]
fn optional_connection_session_scope_accepts_legacy_and_rejects_invalid_types() {
    let mut value: Value =
        serde_json::from_str(&fixture("valid/connection-start-response.json")).unwrap();
    let legacy: ConnectionStartResponse = serde_json::from_value(value.clone()).unwrap();
    assert!(legacy.connection.session_id.is_none());
    assert!(schema_is_valid(
        "connection-start-response.schema.json",
        &value
    ));
    for session_id in [
        Value::Null,
        Value::String("20000000-0000-4000-8000-000000000001".into()),
    ] {
        value["connection"]["session_id"] = session_id.clone();
        assert!(schema_is_valid(
            "connection-start-response.schema.json",
            &value
        ));
        let response: ConnectionStartResponse = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(
            response.connection.session_id.as_deref(),
            session_id.as_str()
        );
    }
    value["connection"]["session_id"] = Value::Bool(true);
    assert!(!schema_is_valid(
        "connection-start-response.schema.json",
        &value
    ));
    assert!(serde_json::from_value::<ConnectionStartResponse>(value).is_err());
}

#[test]
fn shared_valid_fixtures_match_schemas_and_rust_types() {
    check::<Bootstrap>("valid/bootstrap.json", "bootstrap.schema.json");
    check::<PeerOptions>("valid/peer-options.json", "peer-options.schema.json");
    check::<PeerBindingResponse>("valid/peer-binding.json", "peer-binding.schema.json");
    check::<BindPeerRequest>(
        "valid/bind-peer-request.json",
        "bind-peer-request.schema.json",
    );
    check::<ServerSelectionRequest>("valid/probe-results.json", "probe-results.schema.json");
    check::<ProbeResults>("valid/probe-results.json", "probe-results.schema.json");
    check::<ServerCandidatesResponse>(
        "valid/server-candidates.json",
        "server-candidates.schema.json",
    );
    check::<ConnectionStartRequest>(
        "valid/connection-start.json",
        "connection-start.schema.json",
    );
    check::<ConnectionStartRequest>(
        "valid/connection-start-redundant.json",
        "connection-start.schema.json",
    );
    check::<ConnectionStartResponse>(
        "valid/connection-start-response.json",
        "connection-start-response.schema.json",
    );
    check::<ConnectionStartResponse>(
        "valid/connection-start-redundant-response.json",
        "connection-start-response.schema.json",
    );
    check::<RedundantRoleRequest>(
        "valid/connection-redundant-role.json",
        "connection-redundancy.schema.json",
    );
    check::<RedundantRoleResponse>(
        "valid/connection-redundant-role-response.json",
        "connection-redundancy.schema.json",
    );
    check::<RedundantRoleResponse>(
        "valid/connection-redundant-role-rebase-response.json",
        "connection-redundancy.schema.json",
    );
    check::<RedundantStandbyReleaseRequest>(
        "valid/connection-redundant-standby-release.json",
        "connection-redundancy.schema.json",
    );
    check::<RedundantSessionResponse>(
        "valid/connection-redundant-standby-release-response.json",
        "connection-redundancy.schema.json",
    );
    check::<RedundantSessionResponse>(
        "valid/connection-redundant-candidate-commit-response.json",
        "connection-redundancy.schema.json",
    );
    check::<RedundantStandbyAcquireRequest>(
        "valid/connection-redundant-standby-acquire.json",
        "connection-redundancy.schema.json",
    );
    check::<RedundantStandbyAcquireResponse>(
        "valid/connection-redundant-standby-acquire-response.json",
        "connection-redundancy.schema.json",
    );
    check::<RedundantCandidateCommitRequest>(
        "valid/connection-redundant-candidate-commit.json",
        "connection-redundancy.schema.json",
    );
    check::<RedundantStopRequest>(
        "valid/connection-redundant-stop.json",
        "connection-redundancy.schema.json",
    );
    check::<OperationReconcileRequest>(
        "valid/connection-operation-reconcile-redundant-stop.json",
        "connection-operation-reconcile-request.schema.json",
    );
    check::<ConnectionOperationResponse>(
        "valid/connection-operation.json",
        "connection-operation.schema.json",
    );
    check::<ErrorPayload>("valid/error.json", "error.schema.json");
    check::<UpdateManifest>("valid/update-manifest.json", "update-manifest.schema.json");
}

#[test]
fn probe_and_candidate_collections_reject_the_twenty_first_item() {
    let probe = serde_json::from_str::<Value>(&fixture("valid/probe-results.json")).unwrap()
        ["probes"][0]
        .clone();
    let candidate = serde_json::from_str::<Value>(&fixture("valid/server-candidates.json"))
        .unwrap()["candidates"][0]
        .clone();

    let mut probe_results =
        serde_json::from_str::<Value>(&fixture("valid/probe-results.json")).unwrap();
    probe_results["probes"] = Value::Array(vec![probe.clone(); 21]);
    assert!(!schema_is_valid(
        "probe-results.schema.json",
        &probe_results
    ));
    assert!(serde_json::from_value::<ProbeResults>(probe_results.clone()).is_err());
    assert!(serde_json::from_value::<ServerSelectionRequest>(probe_results).is_err());

    let mut start = serde_json::from_str::<Value>(&fixture("valid/connection-start.json")).unwrap();
    start["probes"] = Value::Array(vec![probe; 21]);
    assert!(!schema_is_valid("connection-start.schema.json", &start));
    assert!(serde_json::from_value::<ConnectionStartRequest>(start).is_err());
    let mut outgoing: ConnectionStartRequest =
        serde_json::from_str(&fixture("valid/connection-start.json")).unwrap();
    outgoing.probes = vec![outgoing.probes[0].clone(); 21];
    assert!(serde_json::to_value(outgoing).is_err());

    let mut candidates =
        serde_json::from_str::<Value>(&fixture("valid/server-candidates.json")).unwrap();
    candidates["candidates"] = Value::Array(vec![candidate; 21]);
    assert!(!schema_is_valid(
        "server-candidates.schema.json",
        &candidates
    ));
    assert!(serde_json::from_value::<ServerCandidatesResponse>(candidates).is_err());
}

#[test]
fn legacy_payloads_without_egress_mode_default_to_ipv4() {
    let binding_json =
        fixture("valid/peer-binding.json").replace(",\n    \"egress_mode\": \"prefer_ipv6\"", "");
    let binding: PeerBindingResponse = serde_json::from_str(&binding_json).unwrap();
    assert_eq!(binding.binding.unwrap().egress_mode, EgressMode::Ipv4);

    let start_json =
        fixture("valid/connection-start.json").replace(",\n  \"egress_mode\": \"ipv4\"", "");
    let start: ConnectionStartRequest = serde_json::from_str(&start_json).unwrap();
    assert_eq!(start.egress_mode, EgressMode::Ipv4);

    let response_json = fixture("valid/connection-start-response.json")
        .replace("    \"pool_id\": \"7\",\n", "")
        .replace(",\n    \"egress_mode\": \"ipv4\"", "");
    let response: ConnectionStartResponse = serde_json::from_str(&response_json).unwrap();
    assert_eq!(response.connection.egress_mode, EgressMode::Ipv4);
    assert_eq!(response.connection.pool_id, None);
    assert_eq!(
        response.connection.transport_protocol,
        TransportProtocol::Wireguard
    );
    assert!(
        serde_json::to_value(response).unwrap()["connection"]
            .get("transport_protocol")
            .is_none(),
        "the default transport must not change the legacy response shape"
    );
}

#[test]
fn prefer_ipv6_serializes_as_the_panel_contract_value() {
    assert_eq!(
        serde_json::to_string(&EgressMode::PreferIpv6).unwrap(),
        "\"prefer_ipv6\""
    );
}

#[test]
fn unknown_optional_fields_are_ignored_by_an_older_client() {
    serde_json::from_str::<Bootstrap>(&fixture("compat/bootstrap-extra-optional.json")).unwrap();
}

#[test]
fn unknown_route_enum_is_rejected() {
    assert!(serde_json::from_str::<ConnectionStartRequest>(&fixture(
        "invalid/connection-start-unknown-route.json"
    ))
    .is_err());
}

#[test]
fn unknown_contract_version_is_rejected() {
    let raw =
        fixture("valid/bootstrap.json").replace("\"api_version\": \"1\"", "\"api_version\": \"2\"");
    assert!(serde_json::from_str::<Bootstrap>(&raw).is_err());
}

#[test]
fn common_error_payload_rejects_secret_fields() {
    let raw = fixture("invalid/error-with-config.json");
    assert!(serde_json::from_str::<ErrorPayload>(&raw).is_err());
    let value: Value = serde_json::from_str(&raw).unwrap();
    assert!(!schema_is_valid("error.schema.json", &value));
}

#[test]
fn connection_intent_fixtures_match_schema_and_tolerant_rust_types() {
    check::<ConnectionIntentCapabilityResponse>(
        "valid/connection-intent-capability.json",
        "connection-intent-capability.schema.json",
    );
    check::<OperationReconcileResponse>(
        "valid/connection-operation-reconcile.json",
        "connection-operation-reconcile.schema.json",
    );
    check::<ErrorPayload>(
        "valid/connection-operation-reconcile-conflict.json",
        "error.schema.json",
    );

    assert_eq!(
        serde_json::from_str::<OperationState>(r#""compensating""#).unwrap(),
        OperationState::Compensating,
    );
    assert_eq!(
        serde_json::to_string(&nelomai_contracts::OperationKind::RedundantStart).unwrap(),
        r#""redundant_start""#,
    );
    assert_eq!(
        serde_json::to_string(&nelomai_contracts::OperationKind::RedundantStop).unwrap(),
        r#""redundant_stop""#,
    );
    let start: ConnectionStartRequest =
        serde_json::from_str(&fixture("valid/connection-start.json")).unwrap();
    assert!(!start.require_measured_selection);

    let bootstrap: Bootstrap = serde_json::from_str(&fixture("valid/bootstrap.json")).unwrap();
    assert!(bootstrap.capabilities.is_some());
}

#[test]
fn connection_intent_error_policy_is_complete_and_unambiguous() {
    let policy: Value =
        serde_json::from_str(&fixture("valid/connection-intent-error-policy.json")).unwrap();
    let cases = policy["cases"].as_array().unwrap();
    assert!(!cases.is_empty());

    let mut codes = std::collections::BTreeSet::new();
    for case in cases {
        assert!(codes.insert(case["code"].as_str().unwrap()));
        assert!(matches!(
            case["decision"].as_str().unwrap(),
            "retry_same_operation"
                | "retry_new_operation"
                | "retry_after"
                | "retry_once"
                | "reconcile_then_retry"
                | "reconcile_once"
                | "local_restart"
                | "terminal"
        ));
    }
    for required in [
        "connection_unavailable",
        "service_unavailable",
        "connection_stall_recycle_rate_limited",
        "operation_in_progress",
        "device_operation_busy",
        "operation_id_conflict",
        "ipv6_pool_unavailable",
    ] {
        assert!(codes.contains(required), "missing policy for {required}");
    }
    assert_eq!(policy["retry_after"]["minimum_seconds"], 1);
    assert_eq!(policy["retry_after"]["maximum_seconds"], 900);
    assert_eq!(policy["retry_after"]["fallback_seconds"], 300);
    assert_eq!(policy["unknown_decision"], "terminal");
}

#[test]
fn connection_intent_capability_requires_a_present_enabled_unexpired_snapshot() {
    let capability = ConnectionIntentCapability {
        dns46_dot: None,
        revision: 1,
        expires_at: "2026-08-28T18:05:00Z".to_string(),
        connection_intent_recovery_v1: true,
    };
    assert!(allows_new_connection_intent_operation(
        Some(&capability),
        1_787_940_299,
    ));
    assert!(!allows_new_connection_intent_operation(
        Some(&capability),
        1_787_940_300,
    ));
    assert!(!allows_new_connection_intent_operation(None, 0));

    let disabled = ConnectionIntentCapability {
        dns46_dot: None,
        connection_intent_recovery_v1: false,
        ..capability
    };
    assert!(!allows_new_connection_intent_operation(Some(&disabled), 0,));

    for revision in [0, -1] {
        let invalid = ConnectionIntentCapability {
            dns46_dot: None,
            revision,
            expires_at: "2026-08-28T18:05:00Z".to_string(),
            connection_intent_recovery_v1: true,
        };
        assert!(!allows_new_connection_intent_operation(
            Some(&invalid),
            1_787_940_299,
        ));
    }
}

#[test]
fn connection_intent_capability_accepts_a_server_generation_revision() {
    let capability: ConnectionIntentCapability = serde_json::from_value(serde_json::json!({
        "revision": 1_787_940_300_000_i64,
        "expires_at": "2026-08-28T18:05:00Z",
        "connection_intent_recovery_v1": true
    }))
    .unwrap();

    assert_eq!(capability.revision, 1_787_940_300_000_i64);
}

#[test]
fn wireguard_configuration_is_redacted_from_debug_output() {
    let response: ConnectionStartResponse =
        serde_json::from_str(&fixture("valid/connection-start-response.json")).unwrap();
    let debug = format!("{response:?}");
    assert!(!debug.contains("delivered-only-to-core"));
    assert!(debug.contains("<redacted>"));

    let binding: PeerBindingResponse =
        serde_json::from_str(&fixture("valid/peer-binding.json")).unwrap();
    assert!(!format!("{binding:?}").contains("# client configuration"));
}

#[test]
fn recovery_v2_preserves_two_member_identity_and_redacts_configs() {
    let response: ConnectionStartResponse =
        serde_json::from_str(&fixture("valid/connection-start-redundant-response.json")).unwrap();
    let redundancy = response.redundancy.as_ref().unwrap();
    assert_eq!(
        redundancy.session_id,
        "20000000-0000-4000-8000-000000000001"
    );
    assert_eq!(
        redundancy.standby.as_ref().unwrap().connection.lease_id,
        "20000000-0000-4000-8000-000000000003"
    );
    let primary_probe = response.health_probe.as_ref().unwrap();
    assert_eq!(primary_probe.kind, HealthProbeKind::DnsA);
    assert_eq!(primary_probe.target_ipv4.to_string(), "8.8.8.8");
    assert_eq!(primary_probe.query_name, "nelomai.ru");
    assert_eq!(primary_probe.timeout_ms, 4000);
    assert_eq!(
        redundancy
            .standby
            .as_ref()
            .unwrap()
            .health_probe
            .target_ipv4
            .to_string(),
        "8.8.8.8"
    );
    assert_eq!(
        response.connection.transport_protocol,
        TransportProtocol::Amneziawg3
    );
    let debug = format!("{response:?}");
    assert!(!debug.contains("primary-delivered-only-to-core"));
    assert!(!debug.contains("standby-delivered-only-to-core"));
}

#[test]
fn warm_stop_extension_is_optional_and_typed() {
    let mut value: Value =
        serde_json::from_str(&fixture("valid/connection-start-redundant-response.json")).unwrap();
    let legacy: ConnectionStartResponse = serde_json::from_value(value.clone()).unwrap();
    assert!(!legacy.redundancy.unwrap().warm_stop_v1);
    value["redundancy"]["warm_stop_v1"] = Value::Bool(true);
    assert!(schema_is_valid(
        "connection-start-response.schema.json",
        &value
    ));
    let current: ConnectionStartResponse = serde_json::from_value(value.clone()).unwrap();
    assert!(current.redundancy.unwrap().warm_stop_v1);
    value["redundancy"]["warm_stop_v1"] = Value::String("true".into());
    assert!(!schema_is_valid(
        "connection-start-response.schema.json",
        &value
    ));
    let mut stop: Value =
        serde_json::from_str(&fixture("valid/connection-redundant-stop.json")).unwrap();
    stop["retain_active_peer"] = Value::Bool(true);
    assert!(schema_is_valid("connection-redundancy.schema.json", &stop));
    let retain: RedundantStopRequest = serde_json::from_value(stop.clone()).unwrap();
    assert_eq!(
        serde_json::to_value(retain).unwrap()["retain_active_peer"],
        true
    );
    stop.as_object_mut().unwrap().remove("retain_active_peer");
    let release: RedundantStopRequest = serde_json::from_value(stop.clone()).unwrap();
    assert!(serde_json::to_value(release)
        .unwrap()
        .get("retain_active_peer")
        .is_none());
    stop["retain_active_peer"] = Value::String("true".into());
    assert!(!schema_is_valid("connection-redundancy.schema.json", &stop));
    assert!(serde_json::from_value::<RedundantStopRequest>(stop).is_err());
}

#[test]
fn redundant_health_probe_is_required_and_bounded() {
    let redundant: Value =
        serde_json::from_str(&fixture("valid/connection-start-redundant-response.json")).unwrap();

    let mut missing = redundant.clone();
    missing.as_object_mut().unwrap().remove("health_probe");
    assert!(!schema_is_valid(
        "connection-start-response.schema.json",
        &missing
    ));

    for (field, invalid) in [
        ("kind", serde_json::json!("http")),
        ("target_ipv4", serde_json::json!("2001:4860:4860::8888")),
        ("query_name", serde_json::json!("-invalid.nelomai.ru")),
        ("timeout_ms", serde_json::json!(999)),
    ] {
        let mut value = redundant.clone();
        value["health_probe"][field] = invalid;
        assert!(
            !schema_is_valid("connection-start-response.schema.json", &value),
            "schema accepted invalid health probe field {field}"
        );
        assert!(serde_json::from_value::<ConnectionStartResponse>(value).is_err());
    }

    let legacy: ConnectionStartResponse =
        serde_json::from_str(&fixture("valid/connection-start-response.json")).unwrap();
    assert!(legacy.health_probe.is_none());

    let mut acquire: Value = serde_json::from_str(&fixture(
        "valid/connection-redundant-standby-acquire-response.json",
    ))
    .unwrap();
    acquire.as_object_mut().unwrap().remove("health_probe");
    assert!(!schema_is_valid(
        "connection-redundancy.schema.json",
        &acquire
    ));
    assert!(serde_json::from_value::<RedundantStandbyAcquireResponse>(acquire).is_err());
}

#[test]
fn redundancy_operations_enforce_cas_and_recovery_v2_shapes() {
    let acquire: RedundantStandbyAcquireResponse = serde_json::from_str(&fixture(
        "valid/connection-redundant-standby-acquire-response.json",
    ))
    .unwrap();
    assert_eq!(acquire.health_probe.kind, HealthProbeKind::DnsA);
    assert_eq!(acquire.health_probe.timeout_ms, 4000);

    let rebase: RedundantRoleResponse = serde_json::from_str(&fixture(
        "valid/connection-redundant-role-rebase-response.json",
    ))
    .unwrap();
    assert_ne!(
        Some(rebase.local_active_lease_id.as_str()),
        rebase.session.active_lease_id.as_deref(),
        "rebase must preserve the local observation separately from canonical state"
    );

    let mut role =
        serde_json::from_str::<Value>(&fixture("valid/connection-redundant-role.json")).unwrap();
    role.as_object_mut()
        .unwrap()
        .remove("expected_membership_generation");
    assert!(!schema_is_valid("connection-redundancy.schema.json", &role));

    let mut acquire =
        serde_json::from_str::<Value>(&fixture("valid/connection-redundant-standby-acquire.json"))
            .unwrap();
    let probe = serde_json::from_str::<Value>(&fixture("valid/probe-results.json")).unwrap()
        ["probes"][0]
        .clone();
    acquire["probes"] = Value::Array(vec![probe; 21]);
    assert!(!schema_is_valid(
        "connection-redundancy.schema.json",
        &acquire
    ));
    assert!(serde_json::from_value::<RedundantStandbyAcquireRequest>(acquire).is_err());

    let mut stop =
        serde_json::from_str::<Value>(&fixture("valid/connection-redundant-stop.json")).unwrap();
    stop["recovery_contract_version"] = Value::from(1);
    assert!(!schema_is_valid("connection-redundancy.schema.json", &stop));
    assert!(serde_json::from_value::<RedundantStopRequest>(stop).is_err());

    let mut reconcile = serde_json::from_str::<Value>(&fixture(
        "valid/connection-operation-reconcile-redundant-stop.json",
    ))
    .unwrap();
    reconcile["contract_version"] = Value::from(1);
    assert!(!schema_is_valid(
        "connection-operation-reconcile-request.schema.json",
        &reconcile
    ));

    let mut nullable_role =
        serde_json::from_str::<Value>(&fixture("valid/connection-redundant-role.json")).unwrap();
    nullable_role["reason"] = Value::Null;
    nullable_role["observed_at"] = Value::Null;
    assert!(schema_is_valid(
        "connection-redundancy.schema.json",
        &nullable_role
    ));
    serde_json::from_value::<RedundantRoleRequest>(nullable_role).unwrap();

    let mut nullable_acquire =
        serde_json::from_str::<Value>(&fixture("valid/connection-redundant-standby-acquire.json"))
            .unwrap();
    nullable_acquire["replace_lease_id"] = Value::Null;
    assert!(schema_is_valid(
        "connection-redundancy.schema.json",
        &nullable_acquire
    ));
    serde_json::from_value::<RedundantStandbyAcquireRequest>(nullable_acquire).unwrap();

    let candidate: RedundantStandbyAcquireResponse = serde_json::from_str(&fixture(
        "valid/connection-redundant-standby-acquire-response.json",
    ))
    .unwrap();
    assert_eq!(
        candidate.connection.transport_protocol,
        TransportProtocol::Amneziawg3
    );
    assert!(!format!("{candidate:?}").contains("candidate-delivered-only-to-core"));
}

#[test]
fn recovery_v1_serialization_is_unchanged() {
    let raw = fixture("valid/connection-start.json");
    let mut expected = serde_json::from_str::<Value>(&raw).unwrap();
    expected["require_measured_selection"] = Value::Bool(true);
    expected["recovery_contract_version"] = Value::from(1);
    expected["request_fingerprint"] = Value::String("b".repeat(64));
    let raw = serde_json::to_string(&expected).unwrap();
    let parsed: ConnectionStartRequest = serde_json::from_str(&raw).unwrap();
    assert_eq!(serde_json::to_value(parsed).unwrap(), expected);
}

#[test]
fn recovery_v2_schema_requires_the_complete_redundancy_signature() {
    let value =
        serde_json::from_str::<Value>(&fixture("valid/connection-start-redundant.json")).unwrap();
    assert!(schema_is_valid("connection-start.schema.json", &value));

    let mut missing_reserve = value.clone();
    missing_reserve
        .as_object_mut()
        .unwrap()
        .remove("reserve_enabled");
    assert!(!schema_is_valid(
        "connection-start.schema.json",
        &missing_reserve
    ));

    let mut wrong_recovery = value;
    wrong_recovery["recovery_contract_version"] = Value::from(1);
    assert!(!schema_is_valid(
        "connection-start.schema.json",
        &wrong_recovery
    ));
}

#[test]
fn split_tunnel_wire_types_match_panel_json() {
    let revision: SplitTunnelRevision =
        serde_json::from_str(&fixture("valid/split-tunnel-revision.json")).unwrap();
    assert!(revision.enabled);
    assert_eq!(revision.revision, 7);
    assert_eq!(revision.force_revision, 2);

    let policy: SplitTunnelPolicy =
        serde_json::from_str(&fixture("valid/split-tunnel-policy.json")).unwrap();
    assert_eq!(policy.format_version, 1);
    assert_eq!(policy.mode, SplitTunnelMode::ExcludeSelected);
    policy.validate_timestamps().unwrap();

    let settings: SplitTunnelSettingsUpdate =
        serde_json::from_str(&fixture("valid/split-tunnel-settings.json")).unwrap();
    assert_eq!(settings.mode, SplitTunnelMode::IncludeSelected);
    assert_eq!(settings.selected_packages.len(), 1);

    let apply: SplitTunnelApplyResult =
        serde_json::from_str(&fixture("valid/split-tunnel-apply-result.json")).unwrap();
    assert_eq!(apply.status, SplitTunnelApplyStatus::Applied);
    apply.validate_timestamps().unwrap();
}

#[test]
fn split_tunnel_enums_use_snake_case_and_payload_has_no_inventory() {
    assert_eq!(
        serde_json::to_string(&SplitTunnelMode::ExcludeSelected).unwrap(),
        "\"exclude_selected\""
    );
    assert_eq!(
        serde_json::to_string(&SplitTunnelApplyStatus::RolledBack).unwrap(),
        "\"rolled_back\""
    );

    let settings: SplitTunnelSettingsUpdate =
        serde_json::from_str(&fixture("valid/split-tunnel-settings.json")).unwrap();
    let serialized = serde_json::to_string(&settings).unwrap();
    assert!(!serialized.contains("icon"));
    assert!(!serialized.contains("inventory"));
    assert!(!serialized.contains("installed_packages"));
}

#[test]
fn split_tunnel_transport_parses_unknown_format_but_validates_timestamps() {
    let unknown = fixture("valid/split-tunnel-policy.json")
        .replace("\"format_version\": 1", "\"format_version\": 9");
    let policy: SplitTunnelPolicy = serde_json::from_str(&unknown).unwrap();
    assert_eq!(policy.format_version, 9);

    let invalid = fixture("valid/split-tunnel-policy.json")
        .replace("2026-07-30T12:00:00Z", "not-a-timestamp");
    let policy: SplitTunnelPolicy = serde_json::from_str(&invalid).unwrap();
    assert!(policy.validate_timestamps().is_err());

    let invalid_apply = fixture("valid/split-tunnel-apply-result.json")
        .replace("2026-07-30T12:01:00Z", "yesterday");
    let apply: SplitTunnelApplyResult = serde_json::from_str(&invalid_apply).unwrap();
    assert!(apply.validate_timestamps().is_err());
}

#[test]
fn split_tunnel_debug_omits_packages_names_and_cidrs() {
    let policy: SplitTunnelPolicy =
        serde_json::from_str(&fixture("valid/split-tunnel-policy.json")).unwrap();
    let policy_debug = format!("{policy:?}");
    assert!(policy_debug.contains("revision"));
    assert!(policy_debug.contains("selected_packages_count"));
    assert!(!policy_debug.contains("com.secret.application"));
    assert!(!policy_debug.contains("Яндекс"));
    assert!(!policy_debug.contains("203.0.113.0/24"));

    let settings: SplitTunnelSettingsUpdate =
        serde_json::from_str(&fixture("valid/split-tunnel-settings.json")).unwrap();
    let settings_debug = format!("{settings:?}");
    assert!(settings_debug.contains("selected_packages_count"));
    assert!(!settings_debug.contains("com.private.application"));
    assert!(!settings_debug.contains("Private App"));
}

#[test]
fn async_stop_opt_in_is_preserved_and_false_is_legacy_wire() {
    let raw = fixture("valid/connection-redundant-stop.json");
    let mut value: Value = serde_json::from_str(&raw).unwrap();
    let legacy: RedundantStopRequest = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(legacy).unwrap(), value);
    value["background_cleanup"] = Value::Bool(true);
    value["retain_active_peer"] = Value::Bool(true);
    let request: RedundantStopRequest = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(request).unwrap(), value);
    assert!(schema_is_valid("connection-redundancy.schema.json", &value));
}

#[test]
fn acceptance_is_typed_and_bound_to_the_requested_session() {
    let request: RedundantStopRequest =
        serde_json::from_str(&fixture("valid/connection-redundant-stop-async.json")).unwrap();
    check::<RedundantStopRequest>(
        "valid/connection-redundant-stop-async.json",
        "connection-redundancy.schema.json",
    );
    check::<ConnectionOperationResponse>(
        "valid/connection-operation-accepted.json",
        "connection-operation.schema.json",
    );
    check::<OperationReconcileResponse>(
        "valid/connection-operation-reconcile-accepted.json",
        "connection-operation-reconcile.schema.json",
    );
    let response: ConnectionOperationResponse =
        serde_json::from_str(&fixture("valid/connection-operation-accepted.json")).unwrap();
    assert!(response.stop_acceptance.unwrap().matches_request(&request));
    for name in ["missing-session", "wrong-bool"] {
        let raw = fixture(&format!(
            "invalid/connection-operation-accepted-{name}.json"
        ));
        assert!(serde_json::from_str::<ConnectionOperationResponse>(&raw).is_err());
        assert!(!schema_is_valid(
            "connection-operation.schema.json",
            &serde_json::from_str(&raw).unwrap()
        ));
    }
    let wrong: ConnectionOperationResponse = serde_json::from_str(&fixture(
        "invalid/connection-operation-accepted-changed-scope.json",
    ))
    .unwrap();
    assert!(!wrong.stop_acceptance.unwrap().matches_request(&request));
}

#[test]
fn async_stop_fingerprint_agrees_with_server_and_android_fixture() {
    let value: Value =
        serde_json::from_str(&fixture("valid/connection-redundant-stop-fingerprint.json")).unwrap();
    let request: RedundantStopRequest = serde_json::from_value(value["request"].clone()).unwrap();
    assert_eq!(request.request_fingerprint(), value["request_fingerprint"]);
}

#[test]
fn dot_capability_survives_typed_contract_roundtrip() {
    let mut value: Value = serde_json::from_str(&fixture("valid/bootstrap.json")).unwrap();
    value["capabilities"] = serde_json::json!({"revision":1,"expires_at":"2099-01-01T00:00:00Z",
        "connection_intent_recovery_v1":true,"dns46_dot":{"ready":true,"hostname":"dns.nelomai.ru",
        "endpoint_ipv4s":["93.184.216.34"]}});
    let typed: Bootstrap = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(
        serde_json::to_value(typed).unwrap()["capabilities"]["dns46_dot"],
        value["capabilities"]["dns46_dot"]
    );
}

#[test]
fn dot_ready_fixtures_and_invalid_metadata_agree_with_schema() {
    check::<Bootstrap>("valid/bootstrap-dot-ready.json", "bootstrap.schema.json");
    check::<ConnectionIntentCapabilityResponse>(
        "valid/connection-intent-capability-dot-ready.json",
        "connection-intent-capability.schema.json",
    );
    for name in [
        "private",
        "multicast",
        "ipv6",
        "duplicate",
        "unready",
        "hostname",
        "literal-hostname",
        "wrong-bool",
    ] {
        let raw = fixture(&format!(
            "invalid/connection-intent-capability-dot-{name}.json"
        ));
        assert!(
            serde_json::from_str::<ConnectionIntentCapabilityResponse>(&raw).is_err(),
            "{name}"
        );
        assert!(
            !schema_is_valid(
                "connection-intent-capability.schema.json",
                &serde_json::from_str(&raw).unwrap()
            ),
            "{name}"
        );
    }
}

#[test]
fn bootstrap_connection_async_stop_extension_is_optional_and_typed() {
    let mut value: Value = serde_json::from_str(&fixture("valid/bootstrap.json")).unwrap();
    for (field, expected) in [
        (None, Some(false)),
        (Some(Value::Bool(false)), Some(false)),
        (Some(Value::Bool(true)), Some(true)),
        (Some(Value::String("true".into())), None),
        (Some(Value::Null), None),
    ] {
        if let Some(field) = field {
            value["connection"]["async_stop_v1"] = field;
        }
        assert_eq!(
            schema_is_valid("bootstrap.schema.json", &value),
            expected.is_some()
        );
        let parsed = serde_json::from_value::<Bootstrap>(value.clone());
        assert_eq!(
            parsed.ok().map(|b| b.connection.unwrap().async_stop_v1),
            expected
        );
    }
}

#[test]
fn async_stop_extension_is_optional_and_typed() {
    let mut start: Value =
        serde_json::from_str(&fixture("valid/connection-start-redundant-response.json")).unwrap();
    let legacy: ConnectionStartResponse = serde_json::from_value(start.clone()).unwrap();
    assert!(!legacy.redundancy.unwrap().async_stop_v1);
    start["redundancy"]["async_stop_v1"] = true.into();
    assert!(
        serde_json::from_value::<ConnectionStartResponse>(start.clone())
            .unwrap()
            .redundancy
            .unwrap()
            .async_stop_v1
    );
    start["redundancy"]["async_stop_v1"] = "true".into();
    assert!(!schema_is_valid(
        "connection-start-response.schema.json",
        &start
    ));
    assert!(serde_json::from_value::<ConnectionStartResponse>(start).is_err());
    let mut stop: Value =
        serde_json::from_str(&fixture("valid/connection-redundant-stop.json")).unwrap();
    let legacy: RedundantStopRequest = serde_json::from_value(stop.clone()).unwrap();
    assert!(!legacy.background_cleanup);
    assert!(serde_json::to_value(legacy)
        .unwrap()
        .get("background_cleanup")
        .is_none());
    stop["background_cleanup"] = true.into();
    assert!(schema_is_valid("connection-redundancy.schema.json", &stop));
    let negotiated: RedundantStopRequest = serde_json::from_value(stop.clone()).unwrap();
    assert_eq!(
        serde_json::to_value(negotiated).unwrap()["background_cleanup"],
        true
    );
    stop["background_cleanup"] = "true".into();
    assert!(!schema_is_valid("connection-redundancy.schema.json", &stop));
    assert!(serde_json::from_value::<RedundantStopRequest>(stop).is_err());
}
