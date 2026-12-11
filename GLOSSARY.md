# cred

Per-repository encrypted credentials: an age-encrypted store committed with the code, opened by a personal key that lives outside every repository.

## Language

**Key protection**:
How a cred store's age key is kept at rest and unlocked: a plain file, an OS keystore, or an external system such as 1Password. The one place opening a store may prompt.
_Avoid_: provider, source, keystore (a keystore is one kind of key protection)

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

**Provider**:
The encryption that seals and opens a cred store as a whole. It decides how the store is protected, never where a secret's value comes from.
_Avoid_: backend, source, module

**Source**:
The place a secret's value lives and must be unlocked from: a cred store, 1Password, HashiCorp Vault, KeePass, or a person typing it in. A lease is filled from sources so that they need not stay unlocked.
_Avoid_: provider, backend, module
