//! Debug-only row access trace for addressed mutation cost witnesses.

use std::cell::RefCell;

use super::Table;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Access {
    CacheHit {
        table: Table,
        key: Vec<u8>,
    },
    Read {
        table: Table,
        key: Vec<u8>,
        bytes: usize,
    },
    Write {
        table: Table,
        key: Vec<u8>,
        bytes: usize,
    },
    Range {
        table: Table,
        lower: Vec<u8>,
        upper: Vec<u8>,
    },
    RangeEntry {
        table: Table,
        key: Vec<u8>,
        bytes: usize,
    },
}

thread_local! {
    static ACCESSES: RefCell<Option<Vec<Access>>> = const { RefCell::new(None) };
}

pub(super) fn record(access: Access) {
    ACCESSES.with_borrow_mut(|entries| {
        if let Some(entries) = entries.as_mut() {
            entries.push(access);
        }
    });
}

/// Begin an access trace for the current test thread.
pub fn start_test_trace() {
    ACCESSES.with_borrow_mut(|entries| *entries = Some(Vec::new()));
}

/// Drain the current test thread's row accesses.
#[must_use]
pub fn take_test_trace() -> Vec<Access> {
    ACCESSES.with_borrow_mut(|entries| entries.take().unwrap_or_default())
}
