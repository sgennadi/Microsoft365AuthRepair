# Before / After diagnostics

Run Check & Diagnose as the affected Windows user, then choose a confirmed direct repair. The latest completed diagnostic scan, if no more than 15 minutes old, becomes its baseline. After successful direct repair the existing automatic diagnostic pass supplies post-repair evidence. If the command failed, use Check & Diagnose manually. Before / After is accessible from the status banner even without a baseline. The first complete post-check is frozen; a partial post-check can be replaced by a complete one. The typed direct-repair comparison is now also recorded in the local Repair History (see REPAIR-HISTORY.md).

The comparison contains only 20 allowlisted categorical states, the operation, UTC timestamps, local run ID/log filename, command result and optional user-reported sign-in result. Unknown states are not compared; changed states are not automatically classified as improvement. Office activation and Microsoft 365 sign-in remain distinct. No account, key, raw provider text or token is retained or sent.

Only direct non-elevated repairs are compared in this increment. Administrator-dispatched tasks are not treated as completed repairs; inspect Task status & user logs instead. No extra full scan is forced before a manual repair. A missing/stale baseline is explicitly unavailable. Switching scopes or starting a new repair discards the preceding comparison; the live comparison belongs to the current session while the saved record remains in local Repair History. No anonymous report schema change.

Automated checks exercise fixed states, timing/correlation, partial results and GUI setup. Actual before/after behavior on affected Windows profiles still needs field validation.
