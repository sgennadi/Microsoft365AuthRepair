# Administrator repair logs

Run the GUI normally for direct repair, or with administrator rights for per-user scheduled work. An elevated Current User action still targets the confirmed desktop user and does not reset the alternate administrator's identity. The administrator's dispatch log describes registration/start results; it is not a worker receipt.

Use Task status & user logs in either elevated scope. Select a recorded run and open View selected log. New EXE and PowerShell workers use the same fixed repair_<runId>.log naming in the executing user's LocalAppData/Microsoft365AuthRepair/Logs. Older tasks may have no correlated log. If a profile/log is missing or redirected, the viewer fails closed rather than guessing another user's most recent log. The log is user-writable evidence, read locally as bounded plain text; it is never executed or automatically uploaded.

Immediate-start rejection is a registered-but-unconfirmed task, not successful repair. Review the HRESULT and dispatch log before retrying. A scheduler exit code or successful worker receipt does not prove that Outlook/Office can sign in. The independent PS1 worker supports re-registration and Deep WAM Repair; full Office sign-in reset is EXE-only. No destructive retry is automatic.
