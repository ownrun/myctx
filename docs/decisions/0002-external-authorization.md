# Delegate sign-in and token issuance

**Accepted**

<!-- contents -->
**Contents** &nbsp; [1. Context](#1-context) | [2. Decision](#2-decision) | [3. Alternatives considered](#3-alternatives-considered) | [4. Consequences](#4-consequences)
<!-- /contents -->

<a name="context"></a>

## 1. Context

An in-app OAuth server adds client registration, consent, and token lifecycles to maintain. An in-app admin UI puts account recovery behind the service needing repair.

<a name="decision"></a>

## 2. Decision

An external OAuth 2.1/OIDC server issues tokens; `lifecontext` [validates the audience](../architecture.md) and maps provider identities to local accounts. Record authorization stays in [PostgreSQL](0001-access-model.md); the database owner handles recovery outside the web application.

<a name="alternatives-considered"></a>

## 3. Alternatives considered

- **Built-in authorization server:** duplicates credential, consent, and token management IdPs already provide.
- **Static API keys:** no per-client scopes, consent, or expiry; larger blast radius.
- **In-app admin role:** the web process would bypass RLS.

<a name="consequences"></a>

## 4. Consequences

Sign-in policy lives in one place. The provider must support the [required client flows](../setup.md#register-the-oidc-client); its outage blocks new sign-ins. Token and session lifetimes differ, requiring a [local revocation path](../operations.md#manage-people-and-sessions).
