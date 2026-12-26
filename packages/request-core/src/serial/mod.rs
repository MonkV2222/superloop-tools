//! Addressed private storage. This module has no live caller until conversion.

mod accounting;
mod indexes;
mod initial;
mod key;
mod mutation;
mod object;
mod open;
mod read;
mod schema;
#[cfg(debug_assertions)]
mod test_trace;
#[cfg(debug_assertions)]
pub use test_trace::{Access, start_test_trace, take_test_trace};

use accounting::entry_charge;
pub use initial::initial_rows;
pub use key::{Field, Key, KeyPrefix, Table};
pub use mutation::{ApprovalStep, ApprovalVisit, Mutation, PreparedTotals};
pub use object::{checked, envelope, key_handle};
pub use open::{Opened, ReadOpened, initialize_empty, open, open_read_only, store_present};
pub use read::{
    CheckedRequest, HistoryPage, IndexPage, IndexedRequest, OldestPending, ReadScope, RequestPage,
};
pub use schema::{
    DomainValue, KindSchemas, NestedSchemas, PermissionEscalation, PermissionFollowup,
    PermissionFollowupKind, validate_value,
};

/// Keep the read snapshot and consuming selector's approval binding identical.
fn approval_binding_agrees(
    id: &str,
    ordinal: u64,
    key_event_id: &str,
    source: &serde_json::Value,
    current: &serde_json::Value,
    identity: &PermissionEscalation,
) -> bool {
    ordinal == 0
        && identity.event_id == key_event_id
        && identity.canonical_request_id == id
        && identity.canonical_request_id == crate::request_id(identity.event_id.as_bytes())
        && source["current"]["id"] == id
        && source["current"]["run"] == identity.event_id
        && current["run"] == identity.event_id
}
