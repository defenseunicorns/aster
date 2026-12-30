use std::path::Path;

use aster_redb_store::{Store, StoreZeroizationState};
use serde_json::json;

use crate::Error;

pub(super) fn run(state: &Path, json_output: bool) -> Result<String, Error> {
    let path = state.join("mesh.redb");
    // Use the same read-only audit as `aster inspect`, without opening a runtime.
    let inspection = Store::inspect_existing(&path)?;
    let capacity = Store::inspect_event_client_capacity(&path)?;
    let opaque = inspection.stats;
    let events = inspection.event_stats;
    let states = inspection.state_stats;
    let records = inspection.record_stats;
    let blobs = inspection.blob_stats;
    let controls = inspection.control_stats;
    let zeroization = match inspection.zeroization.state() {
        StoreZeroizationState::Live => "live",
        StoreZeroizationState::CleanupPending => "cleanup-pending",
        StoreZeroizationState::MissionDestroyed => "mission-destroyed",
        StoreZeroizationState::IdentityDestroyed => "identity-destroyed",
        StoreZeroizationState::Complete => "complete",
    };
    let sections = [
        (
            "opaque",
            "Opaque items",
            json!({
                "items": opaque.items,
                "acceptance_markers": opaque.acceptance_markers,
                "payload_bytes": opaque.total_payload_bytes,
                "last_acceptance_marker": opaque.last_acceptance_marker,
            }),
        ),
        (
            "events",
            "Events",
            json!({
                "events": events.events,
                "retiring_events": events.retiring_events,
                "acceptance_markers": events.acceptance_markers,
                "sealed_bytes": events.total_sealed_bytes,
                "last_acceptance_marker": events.last_acceptance_marker,
                "route_cached_events": events.route_cached,
                "retiring_route_cached_events": events.retiring_route_cached,
                "route_cached_bytes": events.route_cached_bytes,
            }),
        ),
        (
            "states",
            "State",
            json!({
                "states": states.states,
                "acceptance_markers": states.acceptance_markers,
                "sealed_bytes": states.total_sealed_bytes,
                "last_acceptance_marker": states.last_acceptance_marker,
                "operations": states.operations,
                "operation_bytes": states.operation_bytes,
            }),
        ),
        (
            "records",
            "Record",
            json!({
                "records": records.records,
                "acceptance_markers": records.acceptance_markers,
                "sealed_bytes": records.total_sealed_bytes,
                "last_acceptance_marker": records.last_acceptance_marker,
                "operations": records.operations,
                "operation_bytes": records.operation_bytes,
            }),
        ),
        (
            "blobs",
            "Blob",
            json!({
                "publications": blobs.publications,
                "acceptance_markers": blobs.acceptance_markers,
                "sealed_bytes": blobs.total_sealed_bytes,
                "last_acceptance_marker": blobs.last_acceptance_marker,
                "operations": blobs.operations,
                "operation_bytes": blobs.operation_bytes,
                "variants": blobs.variants,
                "finalized_variants": blobs.finalized_variants,
                "committed_chunks": blobs.committed_chunks,
                "committed_file_bytes": blobs.committed_file_bytes,
                "reserved_file_bytes": blobs.reserved_file_bytes,
                "pending_sources": blobs.pending_sources,
                "carrier_prefixes": blobs.carrier_prefixes,
                "carrier_fetch_cursors": blobs.carrier_fetch_cursors,
                "network_staging_bytes": blobs.network_staging_bytes,
            }),
        ),
        (
            "event_clients",
            "Event clients",
            json!({
                "clients": capacity.stats.clients,
                "retired_clients": capacity.retired_clients,
                "outstanding_results": capacity.stats.outstanding_results,
                "reverse_edges": capacity.stats.reverse_edges,
                "logical_bytes": capacity.stats.logical_bytes,
            }),
        ),
        (
            "event_client_limits",
            "Event client admission limits",
            json!({
                "max_clients": capacity.limits.max_clients,
                "max_outstanding_results": capacity.limits.max_outstanding_results,
                "max_records": capacity.limits.max_records,
                "max_logical_bytes": capacity.limits.max_logical_bytes,
            }),
        ),
        (
            "controls",
            "Controls",
            json!({
                "controls": controls.controls,
                "applied": controls.applied,
                "pending": controls.pending,
                "sealed_bytes": controls.total_sealed_bytes,
                "head_sequence": controls.head_sequence,
            }),
        ),
    ];
    if json_output {
        let mut report = json!({ "state": state.to_string_lossy(), "zeroization": zeroization });
        for (key, _, values) in sections {
            report[key] = values;
        }
        return Ok(serde_json::to_string_pretty(&report)? + "\n");
    }
    let mut text = format!(
        "Node directory: {}\nZeroization: {zeroization}\n",
        state.display()
    );
    for (_, label, values) in sections {
        text.push_str(&format!("{label}:\n"));
        for (key, value) in values.as_object().expect("summary section is an object") {
            text.push_str(&format!("  {}: {value}\n", key.replace('_', " ")));
        }
    }
    Ok(text)
}
