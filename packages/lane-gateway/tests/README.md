## Integration test matrix · `tab:lanegateway:integration-test-matrix`

**Table (Integration test matrix)**

|Test|Area|Claim|
|----|----|-----|
|(`test:integration:private-gateway-rejects-retired-verdict-commands-before-settings`)||—|
|(`test:integration:private-gateway-version-and-readonly-status-use-installed-identity`)||—|
|(`test:integration:every-serve-generation-blocks-the-watched-signals-on-its-own-thread`)||Serving twice from two different threads leaves both threads with the watched signals blocked, so a second generation cannot take one with its default disposition and end a process whose heartbeat still says `running`.|
|(`test:integration:serve-error-exits-nonzero-with-crash-report`)||A serve-loop filesystem error exits the real CLI nonzero, leaves stdout empty, and publishes crash bytes for the same running heartbeat generation.|
|(`test:integration:serve-terminated-by-sigterm-records-a-stopped-heartbeat`)||A serve killed by its parent's SIGTERM records its own stop and names the signal, so a reader never has to guess why the heartbeat went quiet.|
|(`test:integration:serve-terminated-by-sighup-records-a-stopped-heartbeat`)||A serve whose session goes away takes SIGHUP, which is the delivery a detached terminal or a departing supervisor actually makes, and records it by name rather than dying with the default disposition.|
|(`test:integration:serve-terminated-by-sigint-records-a-stopped-heartbeat`)||An interactive interrupt stops the same way and is named apart from a supervisor's SIGTERM, so a reader can tell an operator from a service manager without another source.|
