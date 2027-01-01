# `superloop-cli-common` · `guide:clicommon:superloop-cli-common`

This tools-only tier-0 crate groups helpers used by several commands:

- `bound_roots` reads run records beneath a directory descriptor supplied by the caller. Linux reads process state from `/proc` and records start ticks since boot. macOS reads state and start time together with `proc_pidinfo` and records the start time in microseconds since the Unix epoch. Compare start stamps only on the originating host. Missing or unreadable evidence alone cannot establish that a process has exited.
- `driver_arguments` interprets explicit driver option words and candidate paths. It handles clustered short options, attached values, the shared argument boundary and effective runs-root selection. Registry matching and settings custody remain with callers.
- `host_priority` reads and applies the inherited host-priority marker for entry and descendant processes.

The machine JSON record and command runners are specified by `superloop-machine-output`. Staged file writes are specified by `superloop-file-publication`. The tools publication manifest reader is owned by `superloop-publication-profile`, and the pure selection plan by `superloop-publication-selection`.
