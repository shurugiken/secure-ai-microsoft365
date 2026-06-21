# Reference Architecture: Adding AI to Microsoft 365

> **Audience:** Engineers and IT admins evaluating how to add AI to Microsoft 365 securely.
> **Scope:** Authentication models, integration layer, trust boundary enforcement, and operational concerns.

---

## Table of Contents

1. [Core Design Principles](#1-core-design-principles)
2. [Authentication Models](#2-authentication-models)
3. [Microsoft Graph as the Integration Layer](#3-microsoft-graph-as-the-integration-layer)
4. [The Trust Boundary — Keeping the LLM Out of the Credential Plane](#4-the-trust-boundary)
5. [Data Flow: A Typical Use Case](#5-data-flow-a-typical-use-case)
6. [Operational Concerns](#6-operational-concerns)
7. [Multi-Tenant Considerations](#7-multi-tenant-considerations)

---

## 1. Core Design Principles

Three rules drive every decision in this architecture:

| Principle | What it means here |
|---|---|
| **Least privilege** | The application registration holds only the permissions it actively needs. Permissions are reviewed and trimmed on a scheduled cadence. |
| **Secrets never in code** | Client secrets, certificates, and connection strings live in Azure Key Vault. Application code retrieves them at runtime via managed identity. No credential appears in source, configuration files, or environment variables checked into source control. |
| **Full auditability** | Every Microsoft Graph call is traceable to a specific service principal, user context, and timestamp in Microsoft Entra sign-in logs and the Microsoft 365 unified audit log. AI-initiated actions are no exception. |

---

## 2. Authentication Models

Microsoft Graph supports two fundamentally different access scenarios. Choosing the right one is a security decision, not a convenience one.

### 2.1 Delegated Access (On-Behalf-Of a Signed-In User)

**OAuth 2.0 flows:** Authorization Code, On-Behalf-Of (OBO), Device Authorization  
**Token claim:** permissions appear in the `scp` claim of the access token

The application acts on behalf of a user who has interactively authenticated. The effective permission set is the **intersection** of what the app has been granted and what the signed-in user is allowed to do. The user's own RBAC and mailbox boundaries are automatically enforced — the app cannot exceed the user's own access, even if a broader permission was granted to the app.

**Use delegated access when:**
- A user is present and initiating the interaction (e.g., a Copilot-style assistant accessed through a web or Teams interface)
- You need the action to appear as the user in audit logs (e.g., sending mail "as" the user)
- The natural scope of the action should be bounded by the user's own permissions

**Security note:** Delegated tokens must not be cached across user sessions or shared between users. Each token is scoped to one user's session.

### 2.2 Application Access (Client Credentials — No Signed-In User)

**OAuth 2.0 flow:** Client Credentials Grant  
**Token claim:** permissions appear in the `roles` claim of the access token

The application authenticates with its own identity using a client secret or (preferred) a certificate. There is no user in the loop. The application can access any resource its permissions cover across the entire tenant.

**Use application access when:**
- The workload runs unattended: scheduled jobs, event-driven automation, background processing
- No user is present to interactively sign in (e.g., a nightly report pipeline, a webhook processor)
- The action logically belongs to the system rather than a specific person

**Security note:** Application permissions are granted tenant-wide. An over-privileged app registration is a blast radius waiting to happen. Scope permissions to exactly what the workload requires — for example, `Mail.Read` on a specific user via resource-specific consent (RSC) rather than `Mail.Read` across all mailboxes. Require admin consent for all application permissions. Rotate or prefer certificate credentials over client secrets; secrets must have an expiration date.

### 2.3 Decision Guide

```
Is a user interactively present?
├── YES → Delegated access (Authorization Code or OBO flow)
│         The user's own permissions constrain the app.
│
└── NO  → Application access (Client Credentials)
          Scope permissions as narrowly as possible.
          Prefer certificate auth over client secrets.
          Store credentials in Azure Key Vault.
```

---

## 3. Microsoft Graph as the Integration Layer

Microsoft Graph (`https://graph.microsoft.com`) is the single, unified REST API for Microsoft 365. It surfaces data and operations across Exchange Online (mail, calendar, contacts), SharePoint, OneDrive, Teams, Entra ID (users, groups, directory), Intune, and more — all behind a consistent authentication model, a consistent permission framework, and consistent audit logging.

**The AI reasons. Graph performs the actions.**

The LLM layer (whether Azure OpenAI, a fine-tuned model, or another provider) is responsible for understanding intent and producing a structured action plan. Microsoft Graph is responsible for executing that plan against the tenant. This separation is what keeps AI integration secure and auditable.

Key properties of Graph as an integration layer:

- **Single auth surface:** One application registration, one token endpoint (`https://login.microsoftonline.com/<TENANT_ID>/oauth2/v2.0/token`), one permission model to govern and audit.
- **Versioned and stable:** Use the `v1.0` endpoint for production workloads. The `beta` endpoint is not supported for production use by Microsoft.
- **OData query support:** Filter, select, expand, and order responses server-side to reduce payload size and network overhead. Push filtering to Graph rather than fetching full datasets and filtering client-side.
- **Unified audit trail:** All Graph API calls are logged in the Microsoft Entra sign-in log and the Microsoft 365 unified audit log, regardless of whether they originated from a human or an automated process.

---

## 4. The Trust Boundary

> **The LLM never holds credentials. The LLM never directly calls the tenant.**

This is the most important architectural constraint in this design. It protects the tenant regardless of what the LLM returns — hallucinated endpoints, malicious prompt injections, or unexpected output formats.

```
┌───────────────────────────────────────────────────────────┐
│                        TRUST BOUNDARY                     │
│                                                           │
│  ┌────────────┐    structured    ┌─────────────────────┐  │
│  │  LLM Layer │ ─── action ───► │  Orchestration Layer │  │
│  │  (proposes)│    (JSON/text)   │  (validates, calls)  │  │
│  └────────────┘                 └──────────┬────────────┘  │
│                                            │               │
│                         credentials        │               │
│                         from Key Vault     │               │
│                                            ▼               │
│                                 ┌─────────────────────┐   │
│                                 │   Microsoft Graph   │   │
│                                 │  graph.microsoft.com│   │
│                                 └─────────────────────┘   │
└───────────────────────────────────────────────────────────┘
```

**What the LLM can do:** Receive context (sanitized, need-to-know only), produce structured intent — for example, `{"action": "send_email", "to": "jdoe@contoso.com", "subject": "...", "body": "..."}`.

**What the LLM cannot do:** Hold or request an access token, call Graph directly, or bypass the orchestration layer's validation logic.

**What the orchestration layer must do:**
1. Validate the LLM's output against an allowlist of permitted actions before executing anything.
2. Retrieve credentials from Azure Key Vault using a managed identity — never from environment variables or configuration files.
3. Acquire the appropriate token (delegated or application) from Microsoft Entra ID.
4. Call Microsoft Graph with that token.
5. Return only the fields the LLM needs for the next reasoning step — do not pass raw Graph responses back in full.

**Prompt injection defense:** Never concatenate unvalidated external content (email bodies, Teams messages, SharePoint file contents) directly into the system prompt. If the LLM must reason over user-supplied content, isolate it as a separate, clearly marked context block with strict output schema enforcement.

---

## 5. Data Flow: A Typical Use Case

**Scenario:** An AI assistant that reads a user's unread emails and drafts replies.

```
User (browser/Teams)
        │
        │ 1. User signs in (Authorization Code flow)
        ▼
Orchestration Service (your app)
        │
        │ 2. Acquire delegated token for the signed-in user
        │    POST https://login.microsoftonline.com/<TENANT_ID>/oauth2/v2.0/token
        │    scope: https://graph.microsoft.com/Mail.Read Mail.Send
        │
        │ 3. Fetch unread mail (with pagination — see §6.3)
        │    GET https://graph.microsoft.com/v1.0/me/messages
        │        ?$filter=isRead eq false
        │        &$select=id,subject,from,bodyPreview
        │        &$top=20
        ▼
Microsoft Graph (returns mail data)
        │
        │ 4. Sanitize: strip full HTML bodies, attachments, PII not needed for task
        │
        ▼
LLM Layer
        │
        │ 5. LLM produces structured draft:
        │    {"action": "create_draft", "replyToId": "...", "body": "..."}
        │
        ▼
Orchestration Service
        │
        │ 6. Validate action against allowlist
        │    Confirm replyToId belongs to the authenticated user's mailbox
        │    (no cross-user access even if permission theoretically allows it)
        │
        │ 7. Create draft via Graph (does NOT send — user reviews first)
        │    POST https://graph.microsoft.com/v1.0/me/messages/{id}/createReply
        │
        ▼
Microsoft Graph
        │
        │ 8. Return draft ID to orchestration layer
        │
        ▼
User sees draft in Outlook for review and explicit send approval
```

**Key security decisions embedded in this flow:**
- `$select` minimizes data exposure to the LLM.
- The LLM produces a draft, not a sent message — human-in-the-loop for consequential actions.
- The orchestration layer re-validates that `replyToId` belongs to the authenticated user before calling Graph.
- The LLM never receives the raw access token.

---

## 6. Operational Concerns

### 6.1 Throttling and Retry/Backoff (HTTP 429)

Microsoft Graph enforces per-app, per-tenant, and per-service request limits. Exceeding them returns `HTTP 429 Too Many Requests`. Every Graph client must handle this.

**Required behavior on 429:**

1. Read the `Retry-After` response header. This value is in seconds.
2. Do not retry until that interval has elapsed.
3. Retry the failed request (not a fresh request to a different endpoint).
4. If the retry fails again with 429, continue honoring `Retry-After` on each response.

**If no `Retry-After` header is present:** Fall back to exponential backoff with jitter. Start at 1–2 seconds and double on each successive failure, capped at a reasonable maximum (e.g., 60 seconds). Bounded retry counts are acceptable for 429; set a maximum (e.g., 5 retries) and surface a failure to the caller after that limit.

**Do not retry a 503 Service Unavailable** unless it includes a `Retry-After` header. Use new HTTP connections for 503 retries.

**Batch-specific handling:** When using `$batch` (see §6.2), a `200 OK` on the batch envelope does not mean all sub-requests succeeded. Each sub-response has its own status code. Throttled sub-requests within a batch return `429` in their individual response body with a `retry-after` header in the JSON content. Collect the highest `retry-after` value across all throttled sub-requests and wait that long before retrying the failed sub-requests in a new batch. The Graph SDK does not automatically retry throttled requests that were part of a batch.

**Circuit breaker:** For sustained throttling, implement a circuit breaker. Stop sending traffic to Graph when sustained 429s indicate a broader limit condition. Gradually reintroduce traffic rather than draining the full queue at once when the circuit closes.

**Recommended practice:** Use the [Microsoft Graph SDKs](https://learn.microsoft.com/graph/sdks/sdks-overview), which implement `Retry-After`-aware retry handlers by default for non-batched requests.

### 6.2 Batching with `$batch`

For workloads that issue many independent Graph requests per operation, JSON batching reduces network round-trips and latency.

**Endpoint:** `POST https://graph.microsoft.com/v1.0/$batch`

**How it works:**
- Bundle up to **20** individual requests in a single HTTP POST.
- Each request in the `requests` array requires a unique `id`, an HTTP `method`, and a relative `url`.
- Responses arrive in a `responses` array; order is not guaranteed — match by `id`.
- The outer batch always returns `200 OK` if it is well-formed. Check each inner response's `status` field individually.

**Example batch request body:**
```json
{
  "requests": [
    {
      "id": "1",
      "method": "GET",
      "url": "/me/messages?$select=id,subject&$top=10"
    },
    {
      "id": "2",
      "method": "GET",
      "url": "/me/events?$select=id,subject,start&$top=10"
    }
  ]
}
```

**Sequencing dependent requests:** Use the `dependsOn` property to declare ordering when one request depends on the result of another. If a depended-upon request fails, the dependent request returns `424 Failed Dependency`.

**Throttling and batching:** Requests in a batch are counted individually against throttling limits. Batching does not give you 20x the per-request throughput — it reduces latency and connection overhead, not request cost.

### 6.3 Pagination with `@odata.nextLink`

Microsoft Graph never guarantees returning all results in a single response. Always write pagination-aware code.

**Pattern:**

When a collection response includes `@odata.nextLink`, there are more pages. Issue a `GET` to the full URL in `@odata.nextLink` to retrieve the next page. Repeat until no `@odata.nextLink` is present in the response.

```
GET https://graph.microsoft.com/v1.0/me/messages?$select=id,subject&$top=50
→ Response includes "value": [...], "@odata.nextLink": "https://graph.microsoft.com/v1.0/me/messages?$select=id,subject&$skiptoken=<opaque>"

GET https://graph.microsoft.com/v1.0/me/messages?$select=id,subject&$skiptoken=<opaque>
→ Response includes "value": [...] — no "@odata.nextLink" means this is the last page
```

**Rules:**
- Treat the `@odata.nextLink` URL as an opaque string. Do not manipulate or reconstruct it.
- Do not attempt to extract and reuse `$skiptoken` or `$skip` values in a hand-crafted URL.
- Always include the full URL from `@odata.nextLink` in the next request, including any originally specified query parameters already encoded into it.
- If a retry during pagination yields a new token, use the token from the **last successful non-retry response** for subsequent pages, not the retry token. Retry tokens are not guaranteed to be valid for future page requests and can cause `DirectoryPageTokenNotFoundException`.

**Controlling page size:** Use `$top` to request a specific page size. Note that different APIs have different maximum page sizes; exceeding the maximum may result in the maximum being silently applied or an error.

### 6.4 Change Notifications vs. Polling

Polling Graph on a timer to detect changes is the wrong pattern for production workloads. It consumes request quota, introduces latency, and scales poorly.

**Use change notifications (webhooks) or delta queries instead.**

#### Change Notifications (Webhooks)

Microsoft Graph pushes a `POST` to your HTTPS endpoint (`notificationUrl`) when a subscribed resource changes.

**Setup:**
1. Your endpoint must be publicly reachable over HTTPS.
2. Create a subscription: `POST https://graph.microsoft.com/v1.0/subscriptions`
   - Set `resource` (e.g., `/me/messages`), `changeType` (e.g., `created,updated`), `notificationUrl`, `expirationDateTime`, and a secret `clientState` value.
3. Graph validates the endpoint by sending a validation token as a query parameter. Your endpoint must echo back the decoded plain-text token within 10 seconds with `HTTP 200 OK` and `Content-Type: text/plain`.
4. Once validated, Graph sends `POST` payloads to your endpoint as changes occur.

**Security on receipt:**
- Always validate `clientState` on every incoming notification. A mismatch means the notification did not originate from Microsoft Graph — discard it and investigate.
- The notification payload contains resource IDs and metadata, not full resource data by default. Make a separate Graph call to fetch the resource if needed. (Rich notifications with resource data are available for some resources but require additional encryption configuration.)

**Subscription lifecycle:** Subscriptions expire. Each notification payload includes `subscriptionExpirationDateTime`. Renew before expiry: `PATCH https://graph.microsoft.com/v1.0/subscriptions/{id}` with a new `expirationDateTime`. Maximum subscription lifetimes vary by resource (e.g., mail subscriptions expire after a maximum of 4,320 minutes / 3 days; Teams subscriptions have different limits). Your automation must handle renewal.

**Delivery channels:** Webhooks are one delivery option. For higher throughput and durability, Graph also supports delivering change notifications to **Azure Event Hubs** and **Azure Event Grid**, which are appropriate for enterprise-scale pipelines.

#### Delta Queries (Change Tracking)

For scenarios where your endpoint is not always reachable or where you want to catch up on changes since a last-known state, use delta queries: `GET https://graph.microsoft.com/v1.0/me/messages/delta`

Delta queries return only the resources that have changed since your last delta token, dramatically reducing data transfer and request cost compared to full polling.

---

## 7. Multi-Tenant Considerations

An application that serves multiple Microsoft 365 tenants (e.g., a managed service provider's tool or an ISV product) requires careful design.

### App Registration Tenancy

- **Single-tenant:** The app registration is valid only in the home tenant (`Accounts in this organizational directory only`). Appropriate for internal enterprise tooling.
- **Multi-tenant:** Register with `Accounts in any organizational directory`. Each customer tenant must explicitly consent to the application, which creates a **service principal** (enterprise application object) in that tenant. Without this service principal, the app cannot acquire tokens for that tenant.

### Admin Consent in Customer Tenants

Application permissions (client credentials flow) always require **admin consent**. For multi-tenant apps, an administrator of each customer tenant must grant consent. The standard pattern is a one-time admin consent URL:

```
https://login.microsoftonline.com/<CUSTOMER_TENANT_ID>/adminconsent
    ?client_id=<CLIENT_ID>
    &redirect_uri=<YOUR_REDIRECT_URI>
```

Only request permissions that are declared in your app registration. Permissions not declared cannot be granted via admin consent from the Microsoft Entra admin center.

### Token Acquisition per Tenant

In the client credentials flow for a specific customer tenant, include that tenant's ID in the token request URL:

```
POST https://login.microsoftonline.com/<CUSTOMER_TENANT_ID>/oauth2/v2.0/token
```

Using `/common/` in place of a specific tenant ID is valid for delegated flows (multi-tenant sign-in) but not for the client credentials flow targeting a specific tenant's data.

### Isolation and Data Residency

- Each tenant's data is logically isolated within Microsoft 365. An application permission granted in Tenant A cannot access Tenant B's data.
- Be explicit about which tenant's token you are using before each Graph call in multi-tenant service code. A token acquired for one tenant will be rejected for another.
- If your service stores or caches Graph data, store it with clear tenant-scoping keys and enforce tenant isolation at the data layer, not just at the API call layer.
- Consider data residency requirements: Microsoft 365 data may be stored in specific geographic regions per the customer's tenant configuration. Ensure your pipeline and storage comply with any contractual or regulatory obligations.

### Audit and Incident Response per Tenant

In a multi-tenant deployment, each customer tenant's Entra sign-in logs and M365 unified audit log contain the record of your application's activity in that tenant. Your application should surface per-tenant audit artifacts to the relevant customer administrator, not aggregate them in a way that could expose one tenant's data to another.

---

## References

- [Microsoft Graph overview](https://learn.microsoft.com/graph/overview)
- [Microsoft Graph permissions overview](https://learn.microsoft.com/graph/permissions-overview)
- [Microsoft identity platform: OAuth 2.0 client credentials flow](https://learn.microsoft.com/entra/identity-platform/v2-oauth2-client-creds-grant-flow)
- [Microsoft identity platform: OAuth 2.0 On-Behalf-Of flow](https://learn.microsoft.com/entra/identity-platform/v2-oauth2-on-behalf-of-flow)
- [Microsoft Graph throttling guidance](https://learn.microsoft.com/graph/throttling)
- [Combine multiple HTTP requests using JSON batching](https://learn.microsoft.com/graph/json-batching)
- [Paging Microsoft Graph data in your app](https://learn.microsoft.com/graph/paging)
- [Set up notifications for changes in resource data](https://learn.microsoft.com/graph/change-notifications-overview)
- [Receive change notifications through webhooks](https://learn.microsoft.com/graph/change-notifications-delivery-webhooks)
- [Best practices for working with Microsoft Graph](https://learn.microsoft.com/graph/best-practices-concept)
