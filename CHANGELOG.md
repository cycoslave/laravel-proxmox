# Changelog

## Unreleased: SAST/SCA audit fixes (2026-12-23)

Fixes from `_reports/sast_sca_20261223.md` (audited at `8b53a46`).

* F-01 (CWE-200): the cached ticket and CSRF token are now held as `SensitiveParameterValue`, like the
  configured password and token, so `var_export()`, `(array)` casts and `json_encode()` of an authenticated
  client no longer contain them. No public API change. Code that reached the private `ticket`/`csrf`
  properties through reflection must now read or write `SensitiveParameterValue` instances.
* F-02 (CWE-235), **behaviour change**: `ProxmoxNode::createUbuntuVMWithSSH()` now throws
  `InvalidArgumentException` when `$params` contains `sshkeys` (any letter case). Previously that entry
  silently replaced the `$sshKey` argument (or the generated key) in the create request while the result still
  reported `$sshKey`/`generated_key`. Pass the key as `$sshKey`; use `createVM()` for an unrestricted
  configuration. The check runs before a key pair is generated or PVE is contacted.
* F-03 (CWE-367), **behaviour change**: `ProxmoxNode::attachDisk()` now returns a failure envelope **without
  writing** when the VM config read returns no array or no well-formed `digest` (40-64 hex characters).
  Previously a missing config selected `scsi0` and a missing digest sent an unguarded POST. Every write now
  carries the digest of the snapshot the `scsiN` slot was chosen from. A digest conflict is returned as a
  failure and is not retried; call `attachDisk()` again to re-read the config.
* F-04 (CWE-670), **behaviour change**: the legacy `ProxmoxNode::resizeVm()` used to `POST` its `$params` to
  `/nodes/{node}/qemu/{vmid}/config` (a general config change) and never resized anything. It now sends
  `PUT /nodes/{node}/qemu/{vmid}/resize` through `qemuResize()`. `$params` must be an array with `disk` (a
  disk slot such as `scsi0`) and `size` (`+10G`, `20G`, …), plus optional `digest` and `skiplock`. Any other
  key, or a malformed value, throws `InvalidArgumentException` before a request is sent; use
  `updateVmConfig()` for config changes. The returned envelope (messages, `node`/`vmid` data) is unchanged.
* F-05 (CWE-754), **behaviour change**: the stop step used by `fixGuestAgent()`, `configureGuestAgent()` and
  `deleteVM(force: true)` no longer turns *any* exception during the graceful shutdown into a hard
  `status/stop`. A hard stop is sent only when the shutdown task failed or timed out **and** a fresh
  `status/current` read still shows the guest `running`; a guest found `stopped` counts as shut down. A
  rejected shutdown request (permission, lock, API or transport error), a polling outage, an unreadable or
  unrecognised state now raise an error and send no hard stop (the public methods report it as before: their
  generic `Failed to …` exception, or `Failed to stop VM {vmid} within timeout period` from `deleteVM()`).
  Subclasses can set `protected bool $guestHardStopFallback = false` to never hard-stop.
* F-06 (CWE-209): the multipart encoder (`multipartFields()`) and the upload-file scan now mark their payload
  argument `#[\SensitiveParameter]`, so an encoding failure no longer leaves the original fields (including
  `CURLStringFile` contents) in the arguments of its trace frames. No API change. The README now recommends
  `zend.exception_ignore_args = On` in production.
* F-07 (CWE-252), **behaviour change**: `ProxmoxNode::deleteMultipleVMs()` no longer files every delete that
  did not throw under `success`. `deleteVM()` reports most failures as a returned `['success' => false, …]`
  envelope; those, and any envelope that is not an array with `success === true`, are now listed under
  `errors` keyed by VM ID (the envelope's message, or `Failed to delete VM {vmid}.`). `success` keeps the
  full envelope of each accepted deletion only. Callers that treated "key present in `success`" as proof
  of removal now get the correct answer; callers that read failures only from `errors` will now see them
  there. `success` still means the API accepted the delete, not that the VM is confirmed gone.
* F-08 (CWE-393), **behaviour change**: the HTTP transport now accepts only a 2xx status. Any other status
  (3xx, 1xx, 0) raises `ApiException` (`getStatusCode()` = the status, message `Proxmox API HTTP {code} for:
  {path}`) before the body is parsed; previously only 400 and above failed, so a 3xx carrying a
  `{"data": …}` body, even `data: null`, was reported as success. Redirects are still not followed
  (`CURLOPT_FOLLOWLOCATION` is now set to `false` explicitly), and the error names neither the host, the
  query string, the `Location` header nor the body. A normal 200 with `data: null` still succeeds. Code
  that caught only 4xx/5xx statuses must now also expect 3xx from `ApiException`. A new protected
  `curlPerform()` method wraps `curl_exec()` for tests and subclasses.
* F-09 (CWE-252): `curl_setopt_array()` is now checked before `curl_exec()`. If cURL rejects the option set,
  the handle is closed, nothing is sent and a `ConnectionException` is thrown (`Proxmox cURL setup failed
  ({errno}): request options were rejected; nothing was sent.`; no host, path or option values). Previously
  the request ran with whatever subset of options had been applied. The handle is now also closed when
  option building throws. A new protected `curlSetOptions()` method wraps `curl_setopt_array()` for tests
  and subclasses.

## Unreleased: QA round 3 endpoint coverage and dependency audit

Added an offline verb and path regression table checked against the
[PVE 9.3.1 API schema](https://pve.proxmox.com/pve-docs/api-viewer/apidoc.js) and, for GlusterFS,
the [PVE 8 schema](https://pve.proxmox.com/pve-docs-8/api-viewer/apidoc.js).
Paths below are relative to `/api2/json`.

| Wrapper | Previous request | Corrected request |
| --- | --- | --- |
| `ProxmoxCluster::updateFirewallSettings` | `PUT /cluster/firewall` | `PUT /cluster/firewall/options` |
| `ProxmoxNode::cephFlags` | `GET /nodes/{node}/ceph/flags` | `GET /cluster/ceph/flags`; `data` is now a list of flag statuses, not a string |
| `ProxmoxNode::setCephFlags` | `POST /nodes/{node}/ceph/flags/{flag}` | `PUT /cluster/ceph/flags/{flag}` with `value=true` |
| `ProxmoxNode::unsetCephFlags` | `DELETE /nodes/{node}/ceph/flags/{flag}` | `PUT /cluster/ceph/flags/{flag}` with `value=false` |
| `ProxmoxNode::createCephMgr` | `POST /nodes/{node}/ceph/mgr` | `POST /nodes/{node}/ceph/mgr/{id}`; `id` moves from `$data` to the path and defaults to the node name |
| `ProxmoxNode::createCephMon` | `POST /nodes/{node}/ceph/mon` | `POST /nodes/{node}/ceph/mon/{monid}`; `monid` moves from `$data` to the path and defaults to the node name |
| `ProxmoxNode::getCephPools` | `GET /nodes/{node}/ceph/pools` | `GET /nodes/{node}/ceph/pool` |
| `ProxmoxNode::createCephPool` | `POST /nodes/{node}/ceph/pools` | `POST /nodes/{node}/ceph/pool` |
| `ProxmoxNode::destroyCephPool` | `DELETE /nodes/{node}/ceph/pools/{name}` | `DELETE /nodes/{node}/ceph/pool/{name}` |
| `ProxmoxNode::cephConfig` | `GET /nodes/{node}/ceph/config` | `GET /nodes/{node}/ceph/cfg/raw` |
| `ProxmoxNode::cephDisks` | `GET /nodes/{node}/ceph/disks` | `GET /nodes/{node}/disks/list` |
| `ProxmoxNode::scanUsb` | `GET /nodes/{node}/scan/usb` | `GET /nodes/{node}/hardware/usb` |
| `ProxmoxNode::getDetailedAgentStatus`, `checkGuestAgentStatus`, `fixGuestAgent`, `configureGuestAgent` | `GET /nodes/{node}/qemu/{vmid}/agent/ping` | `POST /nodes/{node}/qemu/{vmid}/agent/ping`, including bounded polling |
| `ProxmoxNode::scanGlusterfs` | `GET /nodes/{node}/scan/glusterfs` without a server | Same legacy route with required `$server` query parameter; PVE 9 has no replacement |

The updated Ceph routes target PVE 8 and 9; older aliases are not retried. The Composer lockfile
was refreshed for the test checkout without changing `composer.json`.

## Unreleased: opus QA round 1 (LPX-QA1)

Fixes from `_reports/lp_qa_opus_20261124.md`.

### Breaking signature changes

* LPX-QA1-002: `storageStatus(string $node, string $storage)`, `storageRRD(string $node, string $storage, array $params = [])`
  and `storageRRDdata(string $node, string $storage, array $params = [])` now take the storage id and call
  `GET nodes/{node}/storage/{storage}/status|rrd|rrddata`. The old one-argument forms called a non-existent route
  (a storage named `status`/`rrd`/`rrddata`), so no working caller can be affected. `$params` carries the PVE query
  parameters (`ds`, `timeframe`, `cf`). `$storage` is validated like every other path segment.

### Endpoint fixes

* LPX-QA1-003: `qemuAgent()` posts to `nodes/{node}/qemu/{vmid}/agent` (was the non-existent `.../status/agent`).
* LPX-QA1-004: `disk()` (initialise disk with GPT) posts to `nodes/{node}/disks/initgpt` (was the GET-only
  `nodes/{node}/disks` index).

### Ticket authentication

* LPX-QA1-001: the `config/proxmox.php` example showed `PROXMOX_USER=root@pam` next to `PROXMOX_REALM=pam`, which
  logged in as `root@pam@pam`. The example now reads `PROXMOX_USER=root`, and a username that already ends in
  `@<realm>` is sent as is (other `@` characters are kept: pve-realm names such as `jane@example.com` are valid).
  A 401/403 from `POST /access/ticket` now raises `AuthenticationException` with "the Proxmox API rejected the
  credentials" instead of "unable to reach the Proxmox API"; transport failures keep the old message.

### `configureNetwork()` input handling

* LPX-QA1-005: an IPv6 `ip`/`gateway` pair is emitted as `ipconfig0=ip6=<ip>/<prefix>,gw6=<gw>` (the prefix defaults
  to 64); PVE's `ip=`/`gw=` keys take IPv4 only. IPv4 output is unchanged. Mixed families are rejected.
  `configureVMCloudInitNetwork()` also switches to `ip6=`/`gw6=` when `$ip` is an IPv6 literal.
* LPX-QA1-006 (behaviour change): missing, empty or non-IP `ip`/`gateway` values throw `\InvalidArgumentException`
  ("Network parameter [ip] is required." etc.) before any request, instead of an "Undefined array key" warning
  followed by a generic `\Exception`. All input-validation failures of `configureNetwork()` (including the F-04
  delimiter checks on `subnet_mask`, `nameserver`, `searchdomain`) are now thrown unwrapped as
  `\InvalidArgumentException` with their own message; only request failures keep the wrapped
  "Failed to configure network." `\Exception`. `catch (\Exception)` still catches both.

## Unreleased: carbon F-11 (ResponseHelper envelope contracts)

27 `ProxmoxNode` methods now return the documented `ResponseHelper::generate()` envelope
`['success' => bool, 'message' => string, 'data'? => mixed]`. Callers that read the old shapes must update.

### Behaviour changes

* `vmQuery`, `setVMConfig`, `applyCloudInitVM`, `injectSSHCredentials`, `rebuildCloudInit` no longer return the raw
  client payload `['data' => ...]`. They return `['success' => true, 'message' => ..., 'data' => <payload>]`
  (the `data` key is omitted when Proxmox answers `{"data": null}`, as `ResponseHelper::generate()` always does).
  A response without a `data` key is now `['success' => false, 'message' => ...]`. `vmQuery` is a read, so a null
  `data` is also a failure; the four mutations treat a present-but-null `data` as success (LPX-004).
  Migration: `$r['data']` is still the payload on success; check `$r['success']` first.
* `attachSSHKey()` (returns `setVMConfig()`'s result) therefore now returns the envelope too.
  `renameVM()` was adapted internally; its own return value is unchanged.
* 22 node methods (`aplinfo`, `downloadTemplate`, `dns`, `setDns`, `execute`, `migrateAll`, `netstat`, `report`,
  `rrd`, `rrddata`, `spiceShell`, `startAll`, node `reboot`, `stopAll`, `subscription`, `updateSubscription`,
  `setSubscription`, `syslog`, `time`, `setTime`, `createVNCShell`, `vNCWebSocket`): success `data` is now the
  Proxmox payload itself. It was the whole client response, i.e. `$r['data']['data']`.
  Migration: replace `$r['data']['data']` with `$r['data']`. Failure envelopes are unchanged.
* F-11 itself changed return shapes only; it added no parameters and changed no existing parameter. The signature
  additions in this release come from F-08 (`?string $ostype = null`) and the F-01 attribute; see
  "Unreleased: carbon F-01..F-10" below. `configVM()` (protected, result unused) is untouched.

## Unreleased: carbon F-01..F-10

Caller-visible changes from the carbon SAST/SCA remediation (details per finding in
`REMEDIATION_LPX_SAST_SCA.md`). New throws are listed so callers can adapt.

### Signature changes

* F-08: `ProxmoxNode::fixGuestAgent`, `enableGuestAgent` and `configureGuestAgent` gain a trailing optional
  `?string $ostype = null`. Existing calls compile unchanged. See F-08 below for the behaviour change.
* F-01: `#[\SensitiveParameter]` added to `HttpClient::sendRequest`/`buildCurlOptions`,
  `ProxmoxAccess::get/post/put/delete/request`, `ProxmoxStorage::createStorage`, and
  `ProxmoxNode::createStorage`/`setVMConfig`/`writeNewKeyFile`. Attribute only: no behaviour or signature
  change beyond redacting these arguments in stack traces.

### Behaviour changes

* F-02: `new ProxmoxAccess(...)` throws `InvalidArgumentException` for an invalid `host` (must be an RFC 1123
  hostname, IPv4 or IPv6 literal; no userinfo, path, query or port in the host) or a `port` outside 1-65535.
  `ProxmoxManager::resolve()` also rejects missing/empty/non-string `host`/`username` and a non-integer `port`
  with `InvalidArgumentException`.
* F-03: `ProxmoxNode::detachDisk` accepts only slots matching `scsi|sata|ide|virtio|efidisk|tpmstate|unused` plus
  digits; anything else throws `InvalidArgumentException` before a request is sent.
* F-04: cloud-init values (`ip`, `subnet_mask`/`netmask`, `gateway` in `configureNetwork` and
  `configureVMCloudInitNetwork`) are rejected if they contain `,`, `=` or control characters; `nameserver` and
  `searchdomain` reject control characters. `attachSSHKey`/`injectSSHCredentials` validate the key and now send
  `sshkeys` percent-encoded (as `createUbuntuVMWithSSH` already did); multi-line or option-prefixed keys throw.
* F-06: `ProxmoxNode::attachDisk` validates `size`: an integer or `[0-9]{1,12}` with an optional `K`/`M`/`G`/`T`
  suffix (no suffix = GiB). K/M/T are converted to whole GiB (previously mis-read as GiB: `2T` -> 2, `2048M` ->
  2048) and must come to a whole number >= 1. Invalid sizes return the existing `Failed to attach disk.` failure
  envelope with no API call; `'10G'`, `'10'` and `10` still give `local-lvm:10`.
* F-05: `Authenticator` rejects CR/LF/NUL in token id/secret, ticket and CSRF token values
  (`ProxmoxException`; the message names the field, never the value). A missing or non-string
  `CSRFPreventionToken` in the ticket login response now throws `AuthenticationException` instead of raising an
  `Undefined array key` warning.
* F-07: `HttpClient` sends payloads containing a `CURLFile`/`CURLStringFile` as real `multipart/form-data`
  (POST/PUT), so `ProxmoxNode::storageUpload` now uploads the file instead of urlencoding the local path.
  Payloads without a file are unchanged. Unsupported object values in a payload throw `InvalidArgumentException`.
* F-08: the three guest-agent helpers no longer force `ostype=l26`; `ostype` is sent only when the caller passes
  one (validated against the Proxmox qemu ostype list, `InvalidArgumentException` otherwise), so win11/BSD
  profiles are no longer overwritten. A running guest gets a graceful `status/shutdown` first and falls back to
  `status/stop` only if that is refused, fails or times out. Fixed `sleep()` calls and the `deleteVM(force)` loop
  are replaced by bounded task/status polling (`waitForTaskCompletion`, `awaitGuestStatus`); bounds are protected
  properties, not new public parameters. `deleteVM` no longer dereferences a missing `['data']['status']`.
* F-09: `ProxmoxManager::purge()` also resets the five resource singletons (`proxmox-node`, `-cluster`,
  `-storage`, `-pools`, `-access-api`) when purging all or the default connection. Logging in `ProxmoxAccess`
  and `Authenticator` goes through `Support\SafeLog` and is a no-op without a Laravel app, so standalone use no
  longer throws `A facade root has not been set.`
* F-10: `createUbuntuVMWithSSH` removes the generated private/public key files (and an empty per-call temp dir)
  when the VM is not created. The no-Laravel fallback key directory is a private random directory
  (`sys_get_temp_dir()/proxmox-ssh-keys-<hex>`, mode 0700) instead of the shared `/tmp/proxmox-ssh-keys`. The
  host-app `storage/app/proxmox-ssh-keys` root is unchanged and never removed.

## Unreleased — test tooling (LPM-002)

- `vendor/bin/phpunit` no longer needs a coverage driver: `phpunit.xml` configures no coverage reports, so the
  suite runs instead of aborting with "No code coverage driver available … No tests executed".
- `composer test` runs `phpunit --no-coverage`; `composer coverage` uses the opt-in `phpunit-coverage.xml.dist`
  (requires Xdebug or PCOV). `failOnEmptyTestSuite` stays on, so a CI job that runs zero tests fails.

## Unreleased — breaking changes (LPX-SAST-006 / LPX-SAST-007)

Operator-approved public-API break. Callers must update.

### Changed signatures

| Method | Before | After |
|---|---|---|
| `ProxmoxNode::storageUpload` | `(string $node, array $data)` — `GET nodes/{node}/storage/upload` | `(string $node, string $storage, array $data = [])` — `POST nodes/{node}/storage/{storage}/upload` |
| `ProxmoxNode::destroyCephPool` | `(string $node)` — `DELETE nodes/{node}/ceph/pools` | `(string $node, string $name)` — `DELETE nodes/{node}/ceph/pools/{name}` |
| `ProxmoxNode::waitForTaskCompletion` | `(string $node, string $upid)` — polled forever | `(string $node, string $upid, int $timeoutSeconds = 120, int $pollIntervalSeconds = 2)` |

Migration: `storageUpload($node, $data)` → `storageUpload($node, $storage, $data)`;
`destroyCephPool($node)` → `destroyCephPool($node, $poolName)`. `storage` and `name` must match `[A-Za-z0-9_.-]+`
(no `/`, no `..`).

### Behaviour changes

* `checkTaskStatus()` now **throws** `ProxmoxException` (`Task failed with exit status: …`) when the task has stopped
  with an exit status other than `OK`; previously it returned the status envelope (the `throw` was unreachable).
  Running and successful tasks still return the raw envelope. Use `tasksStatus()` if you want the envelope for a failed task.
* `waitForTaskCompletion()` is now bounded. If the task is still running after `$timeoutSeconds` it throws
  `Cycoslave\Proxmox\Exceptions\TaskTimeoutException` (extends `ProxmoxException`); the task keeps running on the
  cluster. **Long tasks (backups, migrations) must pass a larger `$timeoutSeconds`.** `$timeoutSeconds` and
  `$pollIntervalSeconds` must be >= 1 (`InvalidArgumentException` otherwise). Task failure now throws
  `ProxmoxException` (was bare `\Exception`; still catchable as `\Exception`).
* Missing `data` in a task-status response no longer raises an `Undefined array key` warning (treated as "not stopped").

### Input validation

* `$volume` (`storageContentVolume`, `copyStorageContentVolume`, `deleteStorageContentVolume`): accepts Proxmox volume IDs
  such as `local:iso/ubuntu.iso` or `local-lvm:vm-100-disk-0` (`[A-Za-z0-9_.@:+-]` plus inner `/`); rejects empty,
  `.`/`..`/empty path components, `%`, `?`, `#`, backslash, whitespace and control characters. The value is
  `rawurlencode()`d into a single path segment.
* `$cidr` (the six LXC/QEMU `…FirewallIpsetNameCidr` methods): must be an IPv4/IPv6 address with optional prefix
  (`0–32` / `0–128`) and optional single leading `!`; `rawurlencode()`d into one segment. Anything else throws
  `InvalidArgumentException` before a request is sent.
* Both previously used the `[\w.-]` segment validator, which rejected every real volume ID and CIDR.
