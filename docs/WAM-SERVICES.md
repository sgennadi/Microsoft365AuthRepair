# WAM services check

Check & Diagnose now reads six fixed machine services through the native Windows Service Control Manager, using only connect, query configuration and query status permissions. No PowerShell or WMI is required for this service probe. A separate read-only process is bounded by the existing subprocess timeout mechanism. The same check is available in Diagnostics & reports > WAM services.

The core checks cover TokenBroker (Web Account Manager), VaultSvc (Credential Manager), AppXSvc (AppX Deployment), StateRepository (application-model infrastructure). ClipSVC and wlidsvc are supplemental observations, not mandatory Entra sign-in prerequisites. A Manual service stopped while idle is not flagged as defective. Missing or disabled core services and automatic services observed stopped trigger a recommendation to review the intended configuration. Pending, paused, inaccessible or unverified states do not certify readiness. Smart Repair prioritizes service review before cache deletion and requires a verified nonblocking core configuration before offering guided Deep WAM Repair. The existing manual actions and explicit consent are unchanged.

Configuration and status are queried separately, so access denial to one does not erase valid evidence from the other. All output consists of fixed names, startup/state categories and bounded error categories. No service executable path, account, dependency details, credentials, or raw error text is collected or uploaded. This check does not start, stop, enable, disable or configure services; enterprise policy may intentionally configure services differently.

Before/After comparisons now include the coarse CoreWamServices state (21 fields total). This is a local observation, not proof that a service started when needed or that Microsoft 365 sign-in succeeded.

Reference: https://learn.microsoft.com/en-us/windows/iot/iot-enterprise/optimize/services (service descriptions and on-demand startup context; IoT-specific disable guidance is not a general enterprise desktop baseline).

CI tests the fixed protocol, classifications, recommendation gates and UI initialization. Actual SCM queries and service availability under standard and elevated accounts require field validation.
