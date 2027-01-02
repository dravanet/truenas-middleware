# Embedded TCSI controller

This package runs the controller half of
[`truenas-csi`](https://github.com/dravanet/truenas-csi) inside middlewared.
It exposes the controller RPCs needed by the Go TCSI proxy on a local Unix socket
(plaintext TCP is also supported).  nginx routes the `/csi.v1.` paths on the
UI ports to this socket.  The node half remains the Go DaemonSet.

The port keeps the Go driver's on-disk layout:

- driver name `truenas-csi.dravanet.net`
- volume ids `<dataset>` (the Go controller adds its NAS routing prefix)
- snapshot ids `<dataset>@<z-base-32(sha1(snapshot-name))>`
- dataset names `<root>/<z-base-32(sha1(request-name))>`
- base64 volume contexts under the `b64` key
- the same StorageClass selector parameters

## Configuration

The default path is `/data/tcsi/controller.yml`.  Set `TCSI_CONFIG` to an
absolute path to use another file.  The controller is enabled by the presence of
this file.  A missing file leaves the listener disabled; an invalid file leaves
it in the error state.  Middleware startup continues in both cases and
`tcsi.reload` can recover once the file is fixed.

See `controller.yml.example` for a complete example.  The schema is strict:
unknown keys and duplicate YAML keys are rejected.  Schema version 1 groups
configuration by authenticated client:

```yaml
schemaVersion: 1

# Production: omit `server` and use the default listener that nginx fronts.
# Development only:
# server:
#   listen: 127.0.0.1:50051
#   signatureWindow: 15

clients:
  client1:
    # Required: public keys accepted for this client. Key material must be
    # unique across all clients.
    keys:
      # One of ml-dsa-44, ml-dsa-65, or ml-dsa-87.
      - alg: ml-dsa-44
        # Canonical padded base64 of the raw public key bytes: 1312 bytes for
        # ml-dsa-44, 1952 for ml-dsa-65, 2592 for ml-dsa-87.
        publickey: 17K0clSq4NtF55MNSpjSyX2PE5fReJ2voXAksxbpvslPyZRtQvGbeadBO7qjPnFJy0LtURVpOsBB+suYit61/g4dhjEYSZW1ksOX0ilOLhT5CqQUujgmiZrEP0zMrLwm6agyuVEY1ctDPL75ZgsAE44IF/YediyidMNq1VTrIqrBFi5KsBrLoeOMTv2PgLZbMz0PcuVd/nHOnB67mInnxWEGwP1zgDoq7P6v3teqPLLO2lTRK9jNNqeM+XWUO0er0l6ICsRS5XQu0ejRqCr6huWQx1jBWuTShA2SvKGlCQ9ASWWX/KfYuVE/GhvabpUKqpjeRnUH1KT1pPBZkhZYLDVy9i7aiQWrNYFnDEoCd3oz4Mpylf2PT/bRoKOnaD1l9fX3/GDaAj6CbF+SFEwC99G6EHWYdVPqk2f8122ZC3+pnNRa/biDbUPkWfUYffBYR5cJoB6mg1k1+nBGCZDNPcG6QBupS6sd3kGsZ6szGdysoGBI1MTu8n7hOpwX0FOPQw8tZC3CQVZg3niHfY2KvHJSOXjAQuQoX0MZhGxEEmJCl2hEwQ5Va6IVtacZ5Z0MayqW05hZBx/cws3nUkp77a5U6FsxjoVOj+Ky8+36yXGRKCcKr9HlBEw6T9r9n/MfkHhLjo5FlhRKDa9YZRHT2ZYrnqla8Ze05fxg8rHtFd46W+9fib3HnZEFHZsoFudPpUUx79wcvnTUSIV/R2vNWPIcC2U7O3ak4HamVZowJxhVXMY/dIWaq6uSXwI4YcqM0Pe62yhx9n1VMm10URNa1F9KG6aRGPuyyKMO7JOS7z+XcGbJrdXHEMxkexUU0hfZWMcBfD6Q/SDATmdLkEhuk3CjGgAdMvRzl55JBnSefkd/oLdFCPil8jeDErg8Jb04jKCw//dHi69CtxZn7arJfEaxKWQ+WG5bBVoMIRlG1PNuZ1vtWGD6BCoxXZgmFk1qkjfDWl+/SVSQpb1N8ki5XEqud4S2BWcxZqxCRbW0sIKgnpMj5i8geMW3Z4NEbe/XNq06NwLUmwiYRJAKYYMzl7xEGbMNepegs4fBkRR0xNQbU+Mql3rLbw6nXbZbs55Z5wHnaVfe9vLURVnDGncSK1IE47XCGfFoixTtC8C4AbPm6C3NQ+nA6fQXRM2YFb0byIINi7Ej8E+s0bG2hd1aKxuNu/PtkzZw8JWhgLTxktCLELj6u9/MKyRRjjLuoKXgyQTKhEeACD87DNLQuLavZ7w1W5SUAl3HsKePqA46Lb/rUTKIUdYHgZjpSTZRrnh+wCUfkiujDp9R32Km1yeEzz3SBTkxdt+jJKUSvZSXCjbdNKUUqGeR8Os28BRbCatkZRtKAxOymWEaKhxIiRYnWYdooxFAYLpEQ0ht9RUioc6IswmFwhb45u0XjdVnswSg1Mr7qIKig0LxepqiauWNtjAIPSw1j99WbD9dYqQoVnvJ6ozpXKoPNUdLC/qPM5olCrTfzyCDvo7vvBBV4Y/hU3DuyyYFZtg/8GshGq7EPKKbVMzQD4gVokZe8LRlFcx+QfMSTwnv/3OTCatYspoUWaALzlA46TjJZ49y6w5O5f2q5m2fhXP8l/xCtJWfS/i2HXhDPoawM11ukZHE2L9IezkFwQjP1qwksM633LfPUfhNDtaHuV6uscUzwG8NlwI9kqcIJYN7Wbpst9TlawqHwgOGKujzFbpZJejt76Z5NpoiAnZhUfFqll+fgeznbMBwtVhp5NuXhM8FyDCzJCyDEg==
    nfs:
      server: truenas.example.com
      allowedhosts: []
      allowednetworks: [10.0.0.0/8]
    iscsi:
      portal: truenas.example.com:3260
      portalid: 1
      volblocksize: 16K
    configurations:
      default:
        dataset: tank/client1
        deletePolicy: delete
```

`server` is optional and has no `enabled` switch.  Production should not set
it: the default is `unix:/var/run/middlewared-csi.sock`, which nginx routes
`/csi.v1.` to.  For development, `server.listen` can override the address and
accepts `host:port`, `unix:/absolute/path`, or a bare absolute path (stored as
`unix:/absolute/path`).  Unix sockets are made group-writable by the nginx
group (`www` on FreeBSD, `www-data` on Linux).  If you change the path, update
the `/csi.v1.` `grpc_pass` location in the nginx template too.
`server.signatureWindow` is the maximum allowed request timestamp skew in
seconds (default 15, minimum 1).

`clients` is mandatory and may be empty.  An empty `clients` map starts the
listener in a fail-closed state where every request is rejected as
unauthenticated.  Each declared client requires a non-empty `keys` list and a
non-empty `configurations` map.  Client-level `nfs` and `iscsi`
blocks are inherited by every nested volume configuration; a configuration may
override either block.  `deletePolicy` is mandatory for every configuration and
is either `delete` or `retain`.

Configuration names are scoped to their client, so different clients may both
define `default`.  Key material must be unique across the entire configuration:
the same public key cannot be configured more than once, within a client or
across clients.  Dataset roots must be unique globally, and no root may be a
parent or child of another root.  All of a client's keys authenticate all of its
configurations.

Supported `alg` values are `ml-dsa-44`, `ml-dsa-65`, and `ml-dsa-87`.  Keys are
canonical padded base64 encodings of the raw public key bytes, whose size must
match the key type.  Non-canonical base64 and mismatched sizes are rejected.

Keys (and their derived wire key IDs) are never included in `tcsi.status`
output.

To generate a matching key pair, use `truenas-csi keygen` from the Go driver.
Alternatively, generate the same pair with OpenSSL 3.5 or later:

```sh
openssl genpkey -algorithm ML-DSA-65 -out key.pem
chmod 600 key.pem

# Go privatekey: canonical padded base64 of the raw 32-byte seed
openssl asn1parse -in key.pem -strparse 20 -strparse 4 -noout -out - \
  | base64 | tr -d '\n'; echo

# Middleware publickey: canonical padded base64 of the raw public key
openssl pkey -in key.pem -pubout -outform DER \
  | tail -c 1952 | base64 | tr -d '\n'; echo
```

For `ml-dsa-44`, use `-algorithm ML-DSA-44` and `tail -c 1312`; for
`ml-dsa-87`, use `-algorithm ML-DSA-87` and `tail -c 2592`. Put the seed in
the client's `privatekey`, the raw public key in the middleware `publickey`,
and the matching algorithm in both `alg` and `privatekeyalg`. Keep `key.pem`
secret.

Each Go NAS entry needs its own key pair configured under exactly one
middleware client.  Client names are local: the wire identity is the key ID.  Sharing a key between two clients or NAS entries is impossible
because `x-csi-key-id` identifies the middleware client solely by key material.
The client uses one signing key and signs each request with one signature.

The `truenas-csi.dravanet.net/nas` StorageClass parameter is accepted but
ignored here.  The Go controller uses it to select the proxy backend and
adds that NAS name as the volume/snapshot id prefix.  This controller only
sees the dataset part; the dataset selects the configuration.  A client that
talks to this controller directly must therefore use plain dataset ids.

This package is not a standalone CSI driver.  Only the six controller RPCs
forwarded by the Go proxy are implemented: volume
create/delete/validate/expand and snapshot create/delete.  Identity, Node,
and ControllerGetCapabilities are not implemented and return
`UNIMPLEMENTED`.  The embedded controller therefore advertises no CSI
capabilities; the Go `truenas-csi` driver answers `ControllerGetCapabilities`
and determines which capabilities are advertised.

## Authentication

Every implemented gRPC method requires a signature from an ML-DSA key in gRPC
metadata:

```text
x-csi-timestamp: <Unix time in decimal seconds>
x-csi-nonce: <base64 of 16 random bytes>
x-csi-key-id: <base64url of the derived 32-byte key ID>
x-csi-signature: <base64 of ML-DSA signature>
```

All metadata fields, including `x-csi-key-id`, are required.  The signature
covers a canonical payload made of length-prefixed (4-byte big-endian) fields:
the `truenas-csi-auth-v2\0` prefix, then the key ID string, the gRPC method, the
timestamp string, the raw 16-byte nonce, and SHA-256 of the canonical protobuf
request encoding.

The wire key ID (`kid`) is hidden and derived, never configured.  It is the
full 32-byte SHA-256 digest of
`"truenas-csi-key-v1\0" || alg || "\0" || raw_public_key`, encoded as
unpadded base64url (43 characters).  `alg` is the UTF-8 key algorithm string and
`raw_public_key` is the raw public key bytes.  The middleware and Go proxy
compute the same value.

The server looks up the unique configured key and its owning client by
`x-csi-key-id`, verifies the signature with that exact key, and records the
nonce until the timestamp window expires.  The replay cache is shared across
`tcsi.reload` restarts.  Unknown or malformed key IDs and invalid signatures all
return `UNAUTHENTICATED`.

The request's configuration is resolved from the request itself after
authentication:

- `CreateVolume` uses the `truenas-csi.dravanet.net/config` StorageClass
  parameter, or `default` when omitted, resolved only within the authenticated
  client's configurations.
- Volume and snapshot operations resolve the dataset part of the id (after the
  Go proxy strips its NAS prefix) to the unique configuration owning that
  dataset root.
- Controller operations require the authenticated client to own the resolved
  configuration.  `CreateVolume` from a snapshot requires the source snapshot
  and target volume to belong to the same client configuration.

The interceptor verifies the signature before any handler runs.  Timestamps
must be within `server.signatureWindow` of the current time.  Nonces are
recorded per raw public key only after successful verification and are rejected
until their timestamp window expires.

### Key rotation

Keys can be rotated without downtime:

1. Generate a new key pair (with `truenas-csi keygen` or OpenSSL) and add it as
   another item in that client's `keys` list.  Reload middleware; existing
   clients continue to authenticate.
2. Roll the Go proxy client to the new private key and matching
   `privatekeyalg`, for example by updating the Kubernetes Secret and
   restarting pods.
3. Once all clients use the new key, remove the old key item from the client,
   then reload.

ML-DSA verification and test signing use `cryptography`'s ML-DSA API
(`cryptography.hazmat.primitives.asymmetric.mldsa`).

Signatures authenticate requests; they do not encrypt responses or iSCSI
credentials.  Production deployments must terminate TLS (nginx on port 443)
for the TCSI endpoint, and the Go proxy must use a TLS `tcsiaddress`.  Plain
HTTP on port 80 is cleartext and intended only for local/development testing.

## Snapshots

The Go `truenas-csi` driver advertises `CREATE_DELETE_SNAPSHOT` in its
`ControllerGetCapabilities` response and forwards snapshot RPCs to this
controller.  `CreateSnapshot` takes
a local ZFS snapshot of a volume and returns an id in the form
`<dataset>@<snapshot-name>`.  The snapshot name is the same 32-character
SHA1/z-base-32 value used for datasets, so a CSI request name always maps to
the same snapshot.  The Go controller adds the NAS routing prefix to the
client-visible id and strips it again before forwarding snapshot requests.

`DeleteSnapshot` only deletes snapshots whose names have that generated
format.  Malformed ids and missing snapshots are treated as already deleted,
which is required for CSI idempotency.  Manually created snapshots are left
untouched.  If a snapshot has dependent clones, deletion fails with
`FAILED_PRECONDITION`.

`CreateVolume` supports `volume_content_source.snapshot` and restores by
cloning the ZFS snapshot.  The source snapshot and target volume must belong
to the same client configuration, and the target must be in the same ZFS pool
as the snapshot.  The requested capacity must not be smaller than the source
volume/snapshot size, and the resulting volume is a dependent clone until it
is deleted.  Deleting a source volume or snapshot while a clone exists also
fails with `FAILED_PRECONDITION`.  Creating a volume from another volume
(`CLONE_VOLUME`) is not supported by this controller and is not advertised by
`truenas-csi`.

`ListSnapshots` and `GetSnapshot` are not implemented by this controller, and
`truenas-csi` does not advertise `LIST_SNAPSHOTS`.

## Middleware methods

Only two methods are exposed:

- `tcsi.status` returns the listener state (`disabled` when the configuration
  file is missing, `error` when it is invalid, `running` or `stopped`), the
  configuration path and a secret-free summary of the loaded configuration
  grouped by client.
- `tcsi.reload` re-reads the configuration and restarts the listener.

## Using the sidecars

nginx exposes the controller on the UI ports under `/csi.v1.` (HTTP/2 is
required; port 443 uses TLS, port 80 accepts cleartext h2c), forwarding to the
Unix socket.  The Go `truenas-csi` binary keeps serving a pod-local Unix
socket for the sidecars and proxies all controller RPCs to nginx.  Configure
it with one NAS entry per middleware client, each with its own private key:

```yaml
default:
  tcsiaddress: truenas.example.com:443
  # Required for Go client configuration; one of ml-dsa-44, ml-dsa-65, ml-dsa-87.
  privatekeyalg: ml-dsa-65
  privatekey: "<canonical-base64-32-byte-private-key-seed>"
```

The NAS entry name must match the `truenas-csi.dravanet.net/nas` StorageClass
parameter, or be `default` when omitted.  The Go proxy adds that NAS key as the
volume/snapshot id prefix, strips it before forwarding, and signs every request
with that NAS private key.  Middleware identifies the client from the matching
derived key ID in `x-csi-key-id`.  The client's `privatekeyalg` and
`privatekey` must match one configured client key entry (`alg` and
`publickey`); each key can be configured under only one client.  Use
`grpcs://`, `https://` or `tls://` to enable TLS certificate verification.

Direct gRPC clients must also send the signed metadata themselves; standard
CSI sidecars cannot, so use the Go proxy for them.

## Regenerating the stubs

The vendored `csi.proto` is copied verbatim from
`container-storage-interface/spec` tag `v1.13.0`.  The same file is used by
the Go driver in `truenas-csi/pkg/csi/csi.proto`.

The generated files live in `proto/` and are committed.  Regenerate them with
`grpcio-tools==1.84.0`:

```console
python proto/generate.py
```

The runtime requirements are `grpcio>=1.84.0` and `py314-protobuf-7.36.2`
(`protobuf>=7.36.2`).

The script also rewrites the `csi_pb2_grpc.py` import to a package-relative
import.
