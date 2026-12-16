# Delegate sign-in and token issuance

**Accepted**

## Context

Running an OAuth authorization server inside the application meant maintaining
client registration, consent and token lifecycles alongside the identity
provider. An administrator in the same application also put account recovery
behind the service it needed to repair.

## Decision

Let an external authorization server issue tokens. Lifecontext validates
the intended audience and maps a provider identity to a local account. Keep
record authorization in [PostgreSQL](0001-access-model.md) and reserve
administrative recovery for the database owner outside the web application.

## Consequences

Operators manage sign-in policy in one place. They must choose a provider
that supports the [client flows](../setup.md#register-the-oidc-client).
A provider outage can block new sign-ins. A previously issued token and a
browser session can have different lifetimes, so administrators need a
[local revocation path](../operations.md#manage-people-and-sessions).
