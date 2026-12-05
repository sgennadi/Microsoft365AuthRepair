Microsoft 365 Auth Repair - Tenant-Free Field Kit

RC: 1.0.12-rc.1, source 51c2c404d560813f182e5fdf6599326f901b8e8f
Pilot v3 source: 7fb3bd143be52db4d39e6af54192c4a80031ef3c

1. Extract the whole ZIP to a writable local folder on a disposable Windows 11 VM.
2. Take a checkpoint and sign in as an ordinary local user. Do NOT run as administrator.
3. Install PowerShell 7.2+ separately if it is not already available.
4. Run Check.cmd for read-only diagnostics and isolated WebView2 initialization.
   Run Guided.cmd for optional operator-reviewed GUI tests. No automatic repair or tenant login.
5. Review the M365-Pilot-Report-*.json file saved next to the launcher before sharing it.
6. Restore the checkpoint after any explicitly approved manual repair.

The launcher selects the native OS architecture and verifies the package and pilot script against the included manifest. Checksums from the same artifact verify integrity, not independent publisher authenticity. No policy override, automatic elevation, installation or release certification. An exit of 0 describes the isolated controller and package cleanup, not successful Microsoft 365 sign-in. See INTERACTIVE-M365-PILOT.md for test details and remaining acceptance gates.
