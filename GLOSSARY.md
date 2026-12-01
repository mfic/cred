# cred

Per-repository encrypted credentials: an age-encrypted store committed with the code, opened by a personal key that lives outside every repository.

## Language

**Lease**:
A time-limited grant to read a fixed set of named secrets, each carried with its own description, without their source being unlocked, ending at expiry or on revocation. Ending a lease stops cred serving the secret and destroys the lease agent's copy; it does not invalidate the secret at the service that issued it.
_Avoid_: temporary entry, temporary secret, expiring credential, token

**Lease agent**:
The per-user background process that holds every live lease's values in memory, and nowhere else.
_Avoid_: daemon, cache, server

**Lease handle**:
The unguessable token that names one lease and is the only way to read from it; whoever holds it is a lease holder. Not the lease id: the handle reads, the id administers.
_Avoid_: lease token, session key

**Lease id**:
The short, non-secret name for one live lease, used to inspect and revoke it but never to read from it. Unlike the lease handle, it carries no authority over the leased values and may be printed freely.
_Avoid_: lease name, lease handle, slug
