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

The default path is `/data/tcsi/controller.yml`.  Set
`TCSI_CONFIG` to an absolute path to use another file.  The controller
is enabled by the presence of this file.  A missing file leaves the listener
disabled; an invalid file leaves it in the error state.  Middleware startup
continues in both cases and `tcsi.reload` can recover once the file is fixed.

See `controller.yml.example` for a complete example.  The schema is strict:
unknown keys, duplicate YAML keys and the legacy top-level `nas` map are
rejected.  This controller only manages the local NAS, so its global
configuration fields sit directly at the top level rather than nested under a
NAS name.

```yaml
schemaVersion: 1

# Production: omit `server` and use the default listener that nginx fronts.
# Development only:
# server:
#   listen: 127.0.0.1:50051
#   signatureWindow: 15

# Required: named public keys accepted for request authentication.
keys:
  default:
    # One of ml-dsa-44, ml-dsa-65, or ml-dsa-87.
    alg: ml-dsa-44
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
    dataset: tank/csi
    deletePolicy: delete
    # Optional allowlist of top-level key names for this configuration.
    # Omit to accept every key in the top-level map.
    # keys: [default]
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

`nfs` and `iscsi` are inherited by every nested volume configuration.  A
configuration may override either block. `deletePolicy` is mandatory for every
configuration and is either `delete` or `retain`.

`keys` is mandatory, must not be empty, and maps arbitrary non-empty labels to
`{alg, publickey}` entries.  Supported `alg` values are `ml-dsa-44`,
`ml-dsa-65`, and `ml-dsa-87`.  Keys are canonical padded base64
encodings of the raw public key bytes, whose size must match the key type.
Non-canonical base64 and mismatched sizes are rejected.

`configurations.<name>.keys` is an optional non-empty list of labels from the
top-level `keys` map.  Unknown or repeated references are rejected.  When
omitted, the configuration accepts every top-level key; when present, it
accepts only the referenced keys.  Labels are local configuration names only:
they do not appear on the wire and are not user-configurable clientside key IDs.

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

Each remote client needs only one private key per NAS; it does not need
configuration names or dataset roots.  The client uses an ML-DSA key and signs
each request with that single key.  If configurations use
different key allowlists, clients using those configurations must use a key
allowed for them; the volume-id NAS prefix selects the corresponding Go proxy
backend/key.

The legacy `truenas-csi.dravanet.net/nas` StorageClass parameter is accepted
but ignored here.  The Go controller uses it to select the proxy backend and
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
x-csi-key-id: <base64url of the derived 32-byte key ID>   # optional
x-csi-signature: <base64 of ML-DSA signature>
```

The signature covers a canonical payload made of length-prefixed (4-byte
big-endian) fields.  When `x-csi-key-id` is present the payload uses the
`truenas-csi-auth-v2\0` version prefix and contains, in order:

1. the key ID string
2. the gRPC method, for example `/csi.v1.Controller/CreateVolume`
3. the timestamp string
4. the raw 16-byte nonce
5. SHA-256 of the canonical protobuf request encoding

When `x-csi-key-id` is absent, the payload uses the
`truenas-csi-auth-v1\0` version prefix and contains only items 2 through 5.  The server supports both forms; the current Go proxy always
sends v2 with `x-csi-key-id`.

The wire key ID (`kid`) is hidden and derived, never configured.  It is the
full 32-byte SHA-256 digest of
`"truenas-csi-key-v1\0" || alg || "\0" || raw_public_key`, encoded as
unpadded base64url (43 characters).  `alg` is the UTF-8 key algorithm string and
`raw_public_key` is the raw public key bytes.  The middleware and Go proxy
compute the same value.

There is no configuration or dataset scope in the signed payload.  The client
signs with its single NAS key; the server resolves the configuration from the
request, selects that configuration's allowed keys, and filters them by the
optional key ID before verifying the signature.  The key ID only narrows the
candidate set within the resolved scope; it is not a trust decision, and
signature verification remains authoritative.  A malformed, duplicate, or
out-of-scope key ID fails authentication.  Without `x-csi-key-id`, all
eligible keys for the resolved scope are tried.

The canonical protobuf request encoding is implementation-independent: fields
are sorted by field number, maps are sorted by canonical key, and scalar
values are encoded as described by this package's `auth.py` and the Go
proxy's `pkg/controller/tcsi/auth.go`.  Both implementations are checked
against the same known-answer vector.

The request's configuration is resolved on the server from the request itself
and is never trusted from metadata:

- `CreateVolume` uses the `truenas-csi.dravanet.net/config` StorageClass
  parameter, or `default` when omitted.
- Volume and snapshot operations resolve the dataset part of the id (after
  the Go proxy strips its NAS prefix) to the configuration with the longest
  matching dataset root.
- A known configuration selects that configuration's key allowlist (all
  top-level keys when its `keys` list is omitted).  Unknown configurations,
  unknown datasets, malformed ids, and methods without a resolved configuration
  are verified against all configured keys to find the signer.  The resolved
  scope is still passed to the handler; unknown configurations and unsafe ids
  are rejected by the controller.

The interceptor verifies the signature before any handler runs.  Timestamps
must be within `server.signatureWindow` of the current time.  Nonces are
recorded per raw public key only after successful verification and are rejected
until their timestamp window expires; the replay cache is shared across
`tcsi.reload` restarts.  Controller operations additionally require the
server-resolved authenticated scope to equal the configuration resolved from
the operation, and `CreateVolume` from a snapshot requires the source snapshot
and target volume to belong to the same configuration.

### Key rotation

Keys can be rotated without downtime while keeping `schemaVersion: 1`:

1. Generate a new key pair (with `truenas-csi keygen` or OpenSSL) and add it as
   another entry in the top-level `keys` map.  If a configuration has an
   explicit `keys` allowlist, add the new label to that list.  Reload
   middleware; existing clients continue to authenticate.
2. Roll clients to the new private key and matching `privatekeyalg`, for
   example by updating the Kubernetes Secret and restarting pods.
3. Once all clients use the new key, remove the old key from configuration
   allowlists and from the top-level `keys` map, then reload.

ML-DSA verification and test signing use `cryptography`'s ML-DSA API
(`cryptography.hazmat.primitives.asymmetric.mldsa`).

Signatures authenticate requests; they do not encrypt responses or iSCSI
credentials.  Production deployments must terminate TLS (nginx on port 443)
for the TCSI endpoint, and the Go proxy must use a TLS `tcsiaddress`.  Plain HTTP on
port 80 is cleartext and intended only for local/development testing.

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
to the same configuration, and the target must be in the same ZFS pool as the
snapshot.  The requested capacity must not be smaller than the source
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
  configuration path and a secret-free summary of the loaded configuration.
- `tcsi.reload` re-reads the configuration and restarts the listener.

## Using the sidecars

nginx exposes the controller on the UI ports under `/csi.v1.` (HTTP/2 is
required; port 443 uses TLS, port 80 accepts cleartext h2c), forwarding to the
Unix socket.  The Go `truenas-csi` binary keeps serving a pod-local Unix
socket for the sidecars and proxies all controller RPCs to nginx.  Configure
it with the single NAS private key matching middleware:

```yaml
default:
  tcsiaddress: truenas.example.com:443
  # Required for Go client configuration; one of ml-dsa-44, ml-dsa-65, ml-dsa-87.
  privatekeyalg: ml-dsa-65
  privatekey: "<canonical-base64-32-byte-private-key-seed>"
```

The NAS key must match the `truenas-csi.dravanet.net/nas` StorageClass
parameter, or be `default` when that parameter is omitted.  The Go proxy adds
that NAS key as the volume/snapshot id prefix, strips it before forwarding, and
signs every request with that NAS private key and one signature.  It needs no
configuration names or dataset roots.  Middleware resolves the target
configuration from the request, allows the configured keys for that scope, and
verifies the signature.  The client's `privatekeyalg` and `privatekey` must
match one of the configured top-level key entries (`alg` and `publickey`);
the client includes the matching derived key ID in `x-csi-key-id`.  Use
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
