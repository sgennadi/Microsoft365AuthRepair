# Anonymous case metadata (compatible v1 transport)

The current GUI can optionally include a fixed case category when generating a report from Diagnostics & reports. The checkbox is unchecked by default, and only enabled when a current session case has a code or a directly executed repair. The existing explicit review and Send anonymously action still control delivery to a public GitHub issue.

The original event envelope, 29 allowlisted signals, project, schema and fingerprint algorithm are unchanged. Existing component/error_type/code fields carry the optional categories:
- EntraWAMBroker / USER_REPORT for symptom-only reports.
- EntraWAMRepairReregister, EntraWAMRepairOfficeReset or EntraWAMRepairDeep for the actual most recent direct operation.
- DIRECT_REPAIR_NOT_VERIFIED or DIRECT_REPAIR_COMPLETED/FAILED_SIGNIN_UNCHECKED/WORKS/FAILS. WORKS/FAILS are the user's report, not independent cloud authentication. The operation result and sign-in outcome are distinct.
- WAM_REVIEW, a fixed known guide code, or OTHER_SIGNIN_CODE. For a direct repair, the code is the one reported before that operation; it is not a claim about the cause or a post-repair error.

Only the finite metadata values and existing signal values can leave the client. Imported JSON with arbitrary metadata is rejected rather than forwarding a regex-shaped identifier. Old WAM_REVIEW/USER_REPORT reports and the original broker display label remain compatible. Other unsupported historical/custom metadata is rejected. No history entries, timestamps from repair runs, log text, run IDs, account, tenant, event log payload, proxy details or tokens are copied into the report. No reports are auto-sent. Administrator-dispatched tasks and persisted history are deliberately not used as proof of actual sign-in.

The existing shared endpoint remains unchanged. This is wire-schema compatibility, not verification of a live deployment or publication. The client still requires the gateway capability check before any POST. The repository's standalone receiver draft (#33) is not deployed by this change. Offline tests exercise envelope shape, legacy fingerprint mapping, allowlisted metadata, invalid inputs and the optional checkbox. Do not create a public issue just to test CI. A live reviewed submission from a pilot workstation remains necessary to verify delivery.
