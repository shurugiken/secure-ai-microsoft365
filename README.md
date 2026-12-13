# secure-ai-microsoft365

## What it does

This Microsoft 365 reference shows how to register an Entra ID app with a single Microsoft Graph application permission. A Python example reads recent mail and uses an LLM to classify messages, flag urgent items, and draft replies for review.

---

## The Problem

Enterprises want AI on their Microsoft 365 data (email triage, document summarization, meeting intelligence, compliance review). Most bolt it on insecurely:

- App registrations with **Global Administrator** or over-scoped `Mail.ReadWrite` when `Mail.Read` is all that's needed
- Client secrets stored in `.env` files, CI/CD variables, or, worse, committed to source control
- No Conditional Access policy gating the service principal
- No audit log review, no alerting on token issuance, no lifecycle management
- A breach of the AI layer becomes a breach of the entire M365 estate

This repo exists because the common tutorials skip all of that.

---

## What This Repo Demonstrates

- Registering an Entra ID app with **one Graph permission**, plus the steps that limit it to chosen mailboxes
- Documenting credential storage in **Azure Key Vault**
- Calling **Microsoft Graph** with a client secret from Python, and with a delegated sign-in from PowerShell
- Building AI reasoning on top of Graph responses in a way that keeps the LLM call **outside** the trust boundary of your M365 tenant
- Documenting durable audit logging for Graph calls and AI decisions

---

## Architecture

This is the design to aim for in production. The Python example is simpler: it reads its client secret from an environment variable and prints its results.

```mermaid
flowchart TD
    subgraph User / Automation
        U[User or Scheduled Job]
    end

    subgraph AI Layer ["AI Reasoning Layer (outside M365 trust boundary)"]
        LLM[LLM / Orchestration\ne.g. Azure OpenAI, Claude API]
    end

    subgraph Auth ["Auth & Secrets Boundary"]
        AKV[Azure Key Vault\ncertificate or client secret]
        ENTRA[Entra ID\nApp Registration\nleast-privilege scopes]
    end

    subgraph Graph ["Microsoft Graph API"]
        GW[/api/v1.0/me/messages\n/api/v1.0/sites\n/api/v1.0/users/]
    end

    subgraph M365 ["Microsoft 365 Data"]
        EX[Exchange Online\nMail / Calendar]
        SP[SharePoint / OneDrive]
        TEA[Teams]
    end

    U -->|trigger| LLM
    LLM -->|fetch credential at runtime| AKV
    AKV -->|scoped token| ENTRA
    ENTRA -->|OAuth 2.0 access token| GW
    GW --> EX
    GW --> SP
    GW --> TEA
    GW -->|structured payload only\nno raw credentials| LLM
    LLM -->|response + audit record| U
```

> The LLM never holds a token or touches M365 directly. In the reference architecture, credentials flow only at runtime from Key Vault through Entra, never through the AI layer.

---

## Security Model at a Glance

- **Least privilege by design**: each example lists the exact Graph permission(s) required and justifies why broader scopes are refused
- **Secrets never in code**: the Python example reads credentials from environment variables and `.gitignore` blocks `.env` files
- **Certificate-based auth preferred**: client certificates over client secrets where the runtime supports it; secret rotation documented for every fallback
- **Conditional Access setup**: the guide describes a CA policy restricting token issuance
- **Audit logging**: the guide describes audit logs and the Python example prints AI decisions to the terminal
- **Token acquisition**: the Python example checks that Entra returned an access token
- **No persistent token storage**: the Python example uses MSAL's in-memory cache and does not write tokens to disk

---

## Reference architecture

The diagram above shows the **runtime credential flow**. This section drills into the **authorization chain**: how an app or agent goes from "registered in Entra ID" to "allowed to read exactly one mailbox," and where every step lands in the audit trail. `examples/Register-LeastPrivilegeApp.ps1` covers the registration and the grant. An admin limits the mailboxes by hand with the steps in [the security guide](docs/security.md#2-scoping-application-permissions-to-specific-mailboxes).

```mermaid
flowchart TD
    APP["App / Agent<br/>(app-only client-credentials)<br/>MSAL ConfidentialClientApplication"]

    subgraph ENTRA ["Microsoft Entra ID"]
        REG["App Registration<br/>SignInAudience: AzureADMyOrg (single-tenant)<br/>RequiredResourceAccess: Mail.Read (Type=Role)"]
        SP["Enterprise Application<br/>(service principal)"]
        CONSENT["Admin consent<br/>New-MgServicePrincipalAppRoleAssignment<br/>(Global Admin / Privileged Role Admin)"]
        TOKEN["Token endpoint<br/>/oauth2/v2.0/token<br/>scope: graph.microsoft.com/.default"]
    end

    subgraph GRAPH ["Microsoft Graph API (v1.0)"]
        GW["GET /users/{upn}/messages<br/>$select,$top,$orderby — least-data"]
        RBAC["Mailbox scope (set up by hand)<br/>Exchange RBAC for Applications<br/>or an Application Access Policy"]
    end

    subgraph M365 ["Microsoft 365 Data"]
        MBX["Scoped mailbox only<br/>(NOT every mailbox in the tenant)"]
    end

    subgraph AUDIT ["Auditing & Logging"]
        SIGNIN["Entra sign-in logs<br/>(token issuance + Conditional Access result)"]
        UAL["Microsoft Purview Unified Audit Log<br/>MailItemsAccessed / ConsentToApp"]
        SIEM["SIEM / Alerting<br/>(Microsoft Sentinel, Splunk, Elastic)"]
    end

    APP -->|"1 declares scope"| REG
    REG --> SP
    SP -->|"2 grant"| CONSENT
    APP -->|"3 acquire token"| TOKEN
    TOKEN -->|"OAuth 2.0 access token"| GW
    GW -->|"4 enforced by"| RBAC
    RBAC -->|"read-only, scoped"| MBX

    CONSENT -.->|ConsentToApp event| UAL
    TOKEN -.->|every issuance| SIGNIN
    GW -.->|"MailItemsAccessed event"| UAL
    SIGNIN -.-> SIEM
    UAL -.-> SIEM
```

**How each step maps to the code in this repo:**

| Step | What happens | Where it lives |
|---|---|---|
| 1. Declare scope | App registration is created with `RequiredResourceAccess` containing a single app role (`Mail.Read` by default, `Type = 'Role'`), `SignInAudience = AzureADMyOrg` | `Register-LeastPrivilegeApp.ps1` (resolves the role ID live from the Graph service principal, no hardcoded GUIDs) |
| 2. Admin consent | The app role is assigned to the app's own service principal via `New-MgServicePrincipalAppRoleAssignment`. Application permissions always require admin consent, and this grant covers every mailbox until you scope it | `Register-LeastPrivilegeApp.ps1`, step `[5/6]` |
| 3. Acquire token | MSAL client-credentials flow requests `https://graph.microsoft.com/.default`; the issued token reflects the app's granted roles | `email_triage_assistant.py` → `acquire_token()` |
| 4. Call Graph, scoped | `GET /users/{upn}/messages` with `$select`/`$top`; scope the mailbox first. Exchange RBAC takes effect only after the tenant-wide Entra grant is removed, and an Application Access Policy works with that grant in place | `email_triage_assistant.py` → `list_recent_messages()`; scoping commands in `docs/security.md` §2 |
| Audit path | Entra **sign-in logs** record token requests with the Conditional Access result, and the **Purview Unified Audit Log** records consent and mail access. Check that both are on in your tenant. Sending them to a SIEM is a separate setup | `docs/security.md` §4 |

> The dotted lines are the audit trail. These events are recorded by Microsoft, outside the app, so the app is not the only record of what it did.

---

## Repo Map

```
secure-ai-microsoft365/
├── README.md                          # This file
├── docs/
│   ├── architecture.md                # Detailed component walkthrough and trust-boundary diagram
│   └── security.md                    # Threat model, permission rationale, Key Vault setup, CA policy
├── examples/
│   ├── email_triage_assistant.py      # Python: read recent mail via Graph, classify with an LLM, print the results
│   └── Register-LeastPrivilegeApp.ps1 # PowerShell: register an Entra app and grant it one Graph permission
├── tests/
│   └── test_email_triage.py           # Offline checks for the Python example
└── .gitignore                         # Blocks .env, secrets/, *.secret, *.key, *.pem
```

---

## Who This Is For

- **Security engineers** evaluating AI integrations and needing a reference implementation that doesn't cut corners
- **IT architects** at enterprises planning Microsoft 365 Copilot extensions or custom Graph-backed assistants
- **Hiring managers** looking at a candidate's GitHub: this is what a security-first M365 engineer ships
- **Cloud administrators** who inherit an over-permissioned app registration and need a model for what "done right" looks like
- **Developers** new to the Microsoft identity platform who want a correct starting point instead of the insecure quick-start

---

## Prerequisites

- Azure tenant with Entra ID (any tier)
- Azure client secret and Anthropic API key for the Python example
- Python 3.11+ / PowerShell 7.4+
- Microsoft Graph permissions approved by a tenant administrator (see `docs/security.md`)

No tenant ID, client ID, or secret is ever committed here. All placeholders follow the pattern `<TENANT_ID>`, `<CLIENT_ID>`, `contoso.onmicrosoft.com`.

---

## Current limitations

- The registration script grants `Mail.Read` for every mailbox in the tenant. Picking one mailbox in the Python script does not change that, so follow the scoping steps in `docs/security.md` first.
- Secrets come from environment variables. The Key Vault function is a placeholder, and only client secret sign-in works.
- Email fields go to Anthropic with no check for sensitivity labels or personal data.
- It reads one page of recent mail, including messages already marked as read.
- Results print to the terminal. There is no saved audit log, and suggested replies are not placed in the mailbox.

## What's next

- Add a metadata-only mode that leaves the message preview out of the request and the prompt.
- Replace the Key Vault placeholder with a working lookup.

---

## License

MIT. See [LICENSE](LICENSE). Use freely; attribution appreciated.

---

*Built by a USAF Security Forces veteran, Security+ / DoD 8570 IAT II certified, on the principle that AI over enterprise data should be least-privilege and auditable **by default**, not bolted on and hoped for.*
