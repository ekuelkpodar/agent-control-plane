# FIPS 140 deployments

"FIPS mode" here means: every cryptographic operation the service performs is
executed by a FIPS 140-validated module, using approved algorithms. The code
can be arranged to make that possible. Whether a given deployment achieves it
depends on the operating system, the module's certificate and your assessor.
Nothing in this repository is a validation or a certificate.

## What the service uses cryptography for

| Purpose | Algorithm | Notes for FIPS |
| --- | --- | --- |
| Ledger entries, chain heads, registry and policy seals | Ed25519 or ECDSA P-256/SHA-256 | choose with `ACP_SIGNATURE_ALGORITHM` |
| Delegation tokens | EdDSA or ES256 (follows the above) | |
| Evidence encryption | AES-256-GCM, per-tenant data keys | data keys wrapped locally or by Vault Transit |
| Hash chain, digests, API key hashes | SHA-256 | |
| OIDC token verification | RS256, ES256 (EdDSA optional) | set `ACP_OIDC_ALGORITHMS=RS256,ES256` |
| SAML signature verification | RSA or ECDSA with SHA-2 | |
| TLS | the platform's OpenSSL | |
| Reading evidence written by 0.2 | XSalsa20-Poly1305 (libsodium) | **not approved**; disabled in FIPS mode |

Ed25519 is approved by FIPS 186-5, but many validated modules predate it and do
not offer it in approved mode. Check your module's security policy. If in
doubt use `ACP_SIGNATURE_ALGORITHM=ecdsa-p256`, which the FIPS image sets by
default. `acp-admin fips-check` reports which of the two the running library
accepts.

## The FIPS image

`Dockerfile.fips` builds on Red Hat UBI 9:

* `cryptography` is compiled from source against UBI's OpenSSL, so it uses the
  system library instead of the OpenSSL bundled in its wheel;
* `psycopg-binary` (which bundles libpq and OpenSSL) is removed; the driver
  uses the system libpq;
* PyNaCl/libsodium is removed;
* `ACP_FIPS_MODE=true` and `ACP_SIGNATURE_ALGORITHM=ecdsa-p256` are set.

```bash
docker build -f Dockerfile.fips -t agent-control-plane:0.3.0-fips .
docker run --rm agent-control-plane:0.3.0-fips python -m acp.cli.admin fips-check
```

With `ACP_FIPS_MODE=true` the service refuses to start in production unless
OpenSSL reports an active FIPS provider, and it will not read pre-0.3
ciphertext. On RHEL-family hosts the provider is active when the host kernel
is in FIPS mode (`fips=1`); the container inherits that.

In Helm: `--set fips=true` selects the `-fips` image tag and sets the flag.

## Keeping keys in a validated boundary

With `ACP_SIGNER_BACKEND=vault-transit` the signing keys never enter the
service, and `ACP_DATA_ENCRYPTION_TRANSIT_KEY` has Vault wrap the data keys.
If Vault is sealed by an HSM (or is itself the validated module), private-key
operations happen there. Vault Transit supports `ecdsa-p256` keys:

```bash
vault write transit/keys/acp-ledger type=ecdsa-p256
vault write transit/keys/acp-delegation type=ecdsa-p256
vault write transit/keys/acp-data type=aes256-gcm96
```

## Upgrading an existing installation to FIPS mode

1. Evidence encrypted by 0.2 (SecretBox) cannot be read in FIPS mode. Export
   what you must retain before switching, or keep a non-FIPS reader for it.
2. Changing the signature algorithm does not invalidate history. Add the old
   public key to `ACP_LEDGER_VERIFY_KEYS_B64`; verification picks the algorithm
   from each key.

## What has and has not been exercised

CI builds `Dockerfile.fips` and runs `acp-admin fips-check` in it with UBI's
`OPENSSL_FORCE_FIPS_MODE=1`. The test suite runs the P-256 path (ledger, seals,
tokens, Vault Transit) on a standard OpenSSL. Not done: a run on a host whose
kernel is in FIPS mode, the full test suite inside the FIPS image, or any
review by a FIPS laboratory or assessor.
