# Antigravity heartbeat guard · `guide:superloopantigravityhook:heartbeat`

Enable the guard for the current project with `superloop heartbeat on --harness antigravity`. When Stop prompts, call `schedule` with a numeric `DurationSeconds`, `TimerCondition="never"` and no cron expression. Arm only after the prompt. The PreToolUse hook denies an unprompted `schedule` arm while the guard is on. If the turn is blocked on the user with no work in flight, run `superloop heartbeat off --harness antigravity` and then end the turn.

The client’s description of `schedule` says that `TimerCondition` defaults to `"never"`. With `"any"`, any message cancels the timer early. With a sender ID, a message from that sender cancels it. The guard accepts an omitted condition. Write `"never"` explicitly to make your intent clear.

Each prompt permits one `schedule` call, whatever its condition. The guard lets the call run so that it can serve another purpose during the turn. At the first Stop, the guard asks again if the only timer has a condition other than `"never"`, even `null`. After three prompts in one turn, the guard lets the turn end and says so if it still lacks a reliable wakeup.

The conditional timer can still fire alongside its replacement. The guard counts only the reliable one, so an extra message from the first timer leaves the replacement armed. Check whether the work still needs attention before repeating it. Put a retry that needs a delay in its own background task so that the session timer can keep watch over all the work in flight.

The guard reads no Antigravity credential and skips derived and headless sessions.
