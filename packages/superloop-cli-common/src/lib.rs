#![doc = include_str!("../README.md")]

pub mod bound_roots;
pub mod driver_arguments;
pub mod foreign_git;
pub mod host_priority;

#[cfg(target_os = "macos")]
pub mod darwin;
