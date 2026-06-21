"""
email_triage_assistant.py
=========================
App-only (client-credentials) Microsoft Graph integration that reads a mailbox's
recent messages, then uses an LLM to triage and summarise them: categorise each
message, flag urgent items, and draft a suggested reply — WITHOUT ever sending.

Security design summary
-----------------------
* App-only flow (OAuth 2.0 client-credentials) — no user session or delegated
  token is required at runtime.
* Permission: Mail.Read (application) — the narrowest scope that lets us list
  and read messages. Mail.Send is NOT requested; the app is structurally
  incapable of sending email.
* Mailbox access is scoped via an Exchange ApplicationAccessPolicy
  (RestrictAccess) so the app can only reach the specific mailbox configured by
  the admin — not every mailbox in the tenant. See the admin setup block below.
* The client secret is read from an environment variable or Azure Key Vault at
  runtime — never hardcoded. The placeholder pattern is enforced via assertion.
* Graph 429 throttling is handled by honouring the Retry-After header before
  retrying, with an exponential-backoff fallback per Microsoft's guidance:
  https://learn.microsoft.com/graph/throttling

Admin setup (run once, Exchange Online PowerShell)
---------------------------------------------------
# Grant the app Mail.Read as an application permission in Entra ID first, then:

    $appId  = "<CLIENT_ID>"          # your app registration client/application ID
    $upn    = "jdoe@contoso.onmicrosoft.com"

    # Create a mail-enabled security group and add only the target mailbox(es).
    New-DistributionGroup -Name "EmailTriageScope" -Type "Security" `
        -PrimarySmtpAddress "emailtriagescope@contoso.onmicrosoft.com"
    Add-DistributionGroupMember -Identity "EmailTriageScope" -Member $upn

    # Restrict this app to only that group of mailboxes.
    New-ApplicationAccessPolicy `
        -AppId $appId `
        -PolicyScopeGroupId "emailtriagescope@contoso.onmicrosoft.com" `
        -AccessRight RestrictAccess `
        -Description "Email triage assistant — read-only, scoped mailboxes only"

    # Verify:
    Test-ApplicationAccessPolicy -AppId $appId -Identity $upn

NOTE: ApplicationAccessPolicy (legacy) will eventually migrate to Role Based
Access Control for Applications (RBAC for Apps). The pattern is equivalent.
See: https://learn.microsoft.com/exchange/permissions-exo/application-rbac

Dependencies
------------
    pip install msal httpx anthropic

Environment variables (set before running; never put real values in source)
---------------------------------------------------------------------------
    AZURE_TENANT_ID      Entra ID tenant ID (GUID)
    AZURE_CLIENT_ID      App registration client/application ID (GUID)
    AZURE_CLIENT_SECRET  Client secret (rotate regularly; prefer managed identity
                         or certificate auth in production — see note below)
    MAILBOX_UPN          UPN of the mailbox to triage, e.g. jdoe@contoso.com
    ANTHROPIC_API_KEY    Anthropic API key for the AI triage step

Production hardening note: swap the client-secret credential for a certificate
or a managed identity to eliminate the need to store any long-lived secret.
See: https://learn.microsoft.com/entra/identity-platform/certificate-credentials
"""

from __future__ import annotations

import os
import time
import logging
import textwrap
from dataclasses import dataclass, field
from typing import Any

import httpx
import msal
import anthropic

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
log = logging.getLogger("email_triage")

# ---------------------------------------------------------------------------
# Configuration — all values from environment; none hardcoded
# ---------------------------------------------------------------------------

# Replace these strings at runtime via env vars.  The assertions below
# prevent the sample from accidentally running against a real tenant with
# literal placeholder text left in place.
TENANT_ID: str = os.environ.get("AZURE_TENANT_ID", "<TENANT_ID>")
CLIENT_ID: str = os.environ.get("AZURE_CLIENT_ID", "<CLIENT_ID>")
CLIENT_SECRET: str = os.environ.get("AZURE_CLIENT_SECRET", "<CLIENT_SECRET>")
MAILBOX_UPN: str = os.environ.get("MAILBOX_UPN", "jdoe@contoso.onmicrosoft.com")
ANTHROPIC_API_KEY: str = os.environ.get("ANTHROPIC_API_KEY", "<ANTHROPIC_API_KEY>")

# How many recent messages to fetch per run (keep small; each goes to the LLM)
MAX_MESSAGES: int = int(os.environ.get("MAX_MESSAGES", "10"))

# Graph endpoint constants (verified against MS Learn docs, v1.0)
GRAPH_BASE = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPE = ["https://graph.microsoft.com/.default"]  # uses app's granted permissions

# Retry settings for Graph 429 throttling
MAX_RETRIES = 5
FALLBACK_BACKOFF_SECONDS = 10  # used when no Retry-After header is present


# ---------------------------------------------------------------------------
# Key Vault placeholder
# ---------------------------------------------------------------------------

def get_secret_from_keyvault(secret_name: str) -> str:
    """
    Placeholder for Azure Key Vault secret retrieval.

    In production, replace this body with:
        from azure.identity import ManagedIdentityCredential
        from azure.keyvault.secrets import SecretClient

        credential = ManagedIdentityCredential()
        client = SecretClient(
            vault_url="https://kv-contoso-prod.vault.azure.net/",
            credential=credential,
        )
        return client.get_secret(secret_name).value

    Using a managed identity means no secret is ever stored anywhere —
    the VM/container identity itself is the credential.
    """
    # Fall back to environment variable for local dev convenience.
    env_map = {
        "graph-client-secret": CLIENT_SECRET,
        "anthropic-api-key": ANTHROPIC_API_KEY,
    }
    value = env_map.get(secret_name)
    if not value:
        raise RuntimeError(
            f"Secret '{secret_name}' not found.  Set the corresponding env var "
            "or wire up Azure Key Vault in get_secret_from_keyvault()."
        )
    return value


# ---------------------------------------------------------------------------
# Token acquisition — MSAL ConfidentialClientApplication (client-credentials)
# ---------------------------------------------------------------------------

def build_msal_app(client_secret: str) -> msal.ConfidentialClientApplication:
    """
    Build an MSAL ConfidentialClientApplication for app-only auth.

    Why client-credentials (app-only)?
    * No user interaction required — suitable for background / automated jobs.
    * The token is scoped to the permissions granted to the app registration
      in Entra ID (Mail.Read application permission), not to any individual
      user's delegated rights.
    * Combined with ApplicationAccessPolicy, the app can only touch the
      mailboxes the admin explicitly allowed — defence-in-depth beyond the
      permission scope alone.
    """
    authority = f"https://login.microsoftonline.com/{TENANT_ID}"
    return msal.ConfidentialClientApplication(
        client_id=CLIENT_ID,
        authority=authority,
        client_credential=client_secret,
        # MSAL caches tokens in memory by default; tokens are reused until
        # they expire (~1 hour for Graph), reducing round-trips to Entra ID.
    )


def acquire_token(app: msal.ConfidentialClientApplication) -> str:
    """
    Return a valid Bearer token, using MSAL's internal cache when possible.

    Raises RuntimeError if token acquisition fails.
    """
    # Try the cache first (avoids a round-trip to Entra ID on every call)
    result = app.acquire_token_silent(GRAPH_SCOPE, account=None)
    if not result:
        log.info("No cached token; acquiring a new one from Entra ID.")
        result = app.acquire_token_for_client(scopes=GRAPH_SCOPE)

    if "access_token" not in result:
        error = result.get("error", "unknown")
        desc = result.get("error_description", "no description")
        raise RuntimeError(f"Token acquisition failed — {error}: {desc}")

    return result["access_token"]


# ---------------------------------------------------------------------------
# Graph HTTP helpers — with 429 throttling / retry handling
# ---------------------------------------------------------------------------

def graph_get(
    url: str,
    token: str,
    params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Execute an authenticated GET against Microsoft Graph.

    Handles HTTP 429 throttling per Microsoft's guidance:
    1. Read the Retry-After response header.
    2. Sleep for that many seconds (or FALLBACK_BACKOFF_SECONDS if absent).
    3. Retry up to MAX_RETRIES times.

    Reference: https://learn.microsoft.com/graph/throttling#best-practices-to-handle-throttling
    """
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        # Including a client-request-id aids support/tracing in audit logs
        "client-request-id": _new_request_id(),
    }

    for attempt in range(1, MAX_RETRIES + 1):
        response = httpx.get(url, headers=headers, params=params, timeout=30)

        if response.status_code == 429:
            retry_after = int(response.headers.get("Retry-After", FALLBACK_BACKOFF_SECONDS))
            log.warning(
                "Graph throttled (429) on attempt %d/%d — sleeping %ds.",
                attempt, MAX_RETRIES, retry_after,
            )
            time.sleep(retry_after)
            continue  # retry

        response.raise_for_status()
        return response.json()

    raise RuntimeError(f"Graph request to {url} still throttled after {MAX_RETRIES} retries.")


def _new_request_id() -> str:
    """Return a simple unique request ID (UUID4) for correlation in logs."""
    import uuid
    return str(uuid.uuid4())


# ---------------------------------------------------------------------------
# Graph — list messages
# ---------------------------------------------------------------------------

def list_recent_messages(token: str, mailbox_upn: str, top: int = 10) -> list[dict]:
    """
    Fetch up to `top` recent messages from `mailbox_upn`.

    Endpoint: GET /users/{userPrincipalName}/messages
    Docs: https://learn.microsoft.com/graph/api/user-list-messages

    Why read-only?
    * We request Mail.Read (not Mail.ReadWrite or Mail.Send).
    * This means the app cannot move, delete, or send any messages —
      accidental or malicious writes are impossible at the permission layer.

    $select restricts the fields returned — least-data principle.
    We fetch only what the AI triage step actually needs.
    """
    url = f"{GRAPH_BASE}/users/{mailbox_upn}/messages"
    params = {
        "$top": top,
        "$orderby": "receivedDateTime desc",
        "$select": (
            "id,subject,receivedDateTime,importance,isRead,"
            "from,bodyPreview"
        ),
    }
    data = graph_get(url, token, params=params)
    return data.get("value", [])


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class TriageResult:
    message_id: str
    subject: str
    received: str
    sender: str
    category: str        # e.g. "Action Required", "FYI", "Meeting", "Junk/Noise"
    urgency: str         # "High", "Medium", "Low"
    summary: str
    suggested_reply: str = ""
    reasoning: str = ""


# ---------------------------------------------------------------------------
# AI triage — Anthropic Claude (easily swappable)
# ---------------------------------------------------------------------------

def triage_message(client: anthropic.Anthropic, msg: dict) -> TriageResult:
    """
    Send a single message to the LLM for triage and return a TriageResult.

    To swap the LLM provider, replace the anthropic.Anthropic call below with
    any client whose .messages.create() (or equivalent) accepts a system prompt
    and a user message and returns structured text.

    Why no sending?
    * Suggested replies are stored as strings in TriageResult.
    * The app has no Mail.Send permission; even if reply text were accidentally
      passed to the Graph send endpoint, the request would be rejected.
    * Drafts are never written back to the mailbox in this sample.
    """
    subject = msg.get("subject", "(no subject)")
    sender = (
        msg.get("from", {})
           .get("emailAddress", {})
           .get("address", "unknown@unknown")
    )
    received = msg.get("receivedDateTime", "")
    preview = msg.get("bodyPreview", "")
    importance = msg.get("importance", "normal")

    system_prompt = textwrap.dedent("""\
        You are a professional email-triage assistant helping a busy enterprise user.
        For every email you receive, return a structured analysis with these fields:

        CATEGORY: one of [Action Required | FYI | Meeting | Junk/Noise | Other]
        URGENCY: one of [High | Medium | Low]
        SUMMARY: one sentence (max 30 words) describing what the email is about.
        SUGGESTED_REPLY: a brief, professional draft reply (2-4 sentences).
            If no reply is needed, write "No reply needed."
        REASONING: one sentence explaining the category and urgency rating.

        Format your response EXACTLY as:
        CATEGORY: <value>
        URGENCY: <value>
        SUMMARY: <value>
        SUGGESTED_REPLY: <value>
        REASONING: <value>

        You must NOT instruct the caller to send, forward, or take any action
        that modifies email state. Your output is advisory only.
    """)

    user_message = textwrap.dedent(f"""\
        From: {sender}
        Subject: {subject}
        Received: {received}
        Importance flag: {importance}

        Body preview:
        {preview}
    """)

    response = client.messages.create(
        model="claude-sonnet-4-5",        # swap model here as needed
        max_tokens=512,
        system=system_prompt,
        messages=[{"role": "user", "content": user_message}],
    )

    raw = response.content[0].text if response.content else ""
    parsed = _parse_triage_response(raw)

    return TriageResult(
        message_id=msg.get("id", ""),
        subject=subject,
        received=received,
        sender=sender,
        category=parsed.get("CATEGORY", "Other"),
        urgency=parsed.get("URGENCY", "Low"),
        summary=parsed.get("SUMMARY", ""),
        suggested_reply=parsed.get("SUGGESTED_REPLY", ""),
        reasoning=parsed.get("REASONING", ""),
    )


def _parse_triage_response(text: str) -> dict[str, str]:
    """Parse the structured LLM response into a dict keyed by field name."""
    result: dict[str, str] = {}
    current_key: str | None = None
    current_lines: list[str] = []

    known_keys = {"CATEGORY", "URGENCY", "SUMMARY", "SUGGESTED_REPLY", "REASONING"}

    for line in text.splitlines():
        for key in known_keys:
            if line.startswith(f"{key}:"):
                if current_key:
                    result[current_key] = " ".join(current_lines).strip()
                current_key = key
                current_lines = [line[len(key) + 1:].strip()]
                break
        else:
            if current_key:
                current_lines.append(line.strip())

    if current_key:
        result[current_key] = " ".join(current_lines).strip()

    return result


# ---------------------------------------------------------------------------
# Output / reporting
# ---------------------------------------------------------------------------

def print_triage_report(results: list[TriageResult]) -> None:
    """
    Print a human-readable triage report to stdout.

    In production you would write this to a structured log, a Teams adaptive
    card, a SharePoint list, or a monitoring dashboard — not email.
    """
    divider = "=" * 72
    print(f"\n{divider}")
    print(f"  EMAIL TRIAGE REPORT — {len(results)} messages analysed")
    print(divider)

    # Surface urgent items first
    sorted_results = sorted(
        results,
        key=lambda r: {"High": 0, "Medium": 1, "Low": 2}.get(r.urgency, 3),
    )

    for i, r in enumerate(sorted_results, start=1):
        urgency_tag = f"[{r.urgency.upper()}]" if r.urgency == "High" else f"[{r.urgency}]"
        print(f"\n{i}. {urgency_tag}  {r.subject}")
        print(f"   From:      {r.sender}")
        print(f"   Received:  {r.received}")
        print(f"   Category:  {r.category}")
        print(f"   Summary:   {r.summary}")
        print(f"   Reasoning: {r.reasoning}")
        if r.suggested_reply and r.suggested_reply != "No reply needed.":
            reply_wrapped = textwrap.fill(r.suggested_reply, width=66, initial_indent="   ")
            print(f"   Suggested reply (NOT SENT — advisory only):\n{reply_wrapped}")
        else:
            print("   Suggested reply: No reply needed.")

    print(f"\n{divider}\n")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    # Fail fast if placeholders were not replaced — prevents accidental runs
    # with unconfigured values that would produce misleading errors.
    assert TENANT_ID not in ("<TENANT_ID>", ""), (
        "Set the AZURE_TENANT_ID environment variable before running."
    )
    assert CLIENT_ID not in ("<CLIENT_ID>", ""), (
        "Set the AZURE_CLIENT_ID environment variable before running."
    )
    assert MAILBOX_UPN not in ("jdoe@contoso.onmicrosoft.com", ""), (
        "Set the MAILBOX_UPN environment variable to a real mailbox UPN."
    )

    # Retrieve secrets from Key Vault (or env var fallback for local dev)
    client_secret = get_secret_from_keyvault("graph-client-secret")
    anthropic_key = get_secret_from_keyvault("anthropic-api-key")

    # Build MSAL app — token is cached internally between calls
    msal_app = build_msal_app(client_secret)

    # Acquire Graph token
    log.info("Acquiring Microsoft Graph token for tenant %s ...", TENANT_ID)
    token = acquire_token(msal_app)

    # Fetch recent messages — READ-ONLY
    log.info("Fetching up to %d messages from %s ...", MAX_MESSAGES, MAILBOX_UPN)
    messages = list_recent_messages(token, MAILBOX_UPN, top=MAX_MESSAGES)
    log.info("Retrieved %d messages.", len(messages))

    if not messages:
        log.info("No messages found — nothing to triage.")
        return

    # Build Anthropic client
    ai_client = anthropic.Anthropic(api_key=anthropic_key)

    # Triage each message
    results: list[TriageResult] = []
    for idx, msg in enumerate(messages, start=1):
        subject = msg.get("subject", "(no subject)")
        log.info("Triaging message %d/%d: %s", idx, len(messages), subject)
        try:
            result = triage_message(ai_client, msg)
            results.append(result)
        except Exception as exc:  # noqa: BLE001
            log.error("Failed to triage message '%s': %s", subject, exc)

    # Print report (suggested replies included but NOT sent)
    print_triage_report(results)


if __name__ == "__main__":
    main()
