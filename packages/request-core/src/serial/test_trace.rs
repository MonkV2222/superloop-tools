//! Test-only row access trace for addressed mutation cost witnesses.

use std::cell::RefCell;

use super::Table;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    Read(Table),
    Write(Table),
    Range(Table),
}

thread_local! {
    static ACCESSES: RefCell<Vec<Access>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn record(access: Access) {
    ACCESSES.with_borrow_mut(|entries| entries.push(access));
}

/// Drain the current test thread's row accesses.
#[must_use]
pub fn take_test_trace() -> Vec<Access> {
    ACCESSES.with_borrow_mut(std::mem::take)
}
