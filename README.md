![Logo](admin/simple-proxy-manager.png)
# ioBroker.simple-proxy-manager

[![NPM version](https://img.shields.io/npm/v/iobroker.simple-proxy-manager.svg)](https://www.npmjs.com/package/iobroker.simple-proxy-manager)
[![Downloads](https://img.shields.io/npm/dm/iobroker.simple-proxy-manager.svg)](https://www.npmjs.com/package/iobroker.simple-proxy-manager)
![Number of Installations](https://iobroker.live/badges/simple-proxy-manager-installed.svg)
![Current version in stable repository](https://iobroker.live/badges/simple-proxy-manager-stable.svg)

[![NPM](https://nodei.co/npm/iobroker.simple-proxy-manager.png?downloads=true)](https://nodei.co/npm/iobroker.simple-proxy-manager/)

**Tests:** [![Test and Release](https://github.com/lubepi/ioBroker.simple-proxy-manager/workflows/Test%20and%20Release/badge.svg)](https://github.com/lubepi/ioBroker.simple-proxy-manager/actions?query=workflow%3A%22Test+and+Release%22)

Simple HTTPS/HTTP reverse proxy manager for ioBroker.

## Features

- **HTTPS + HTTP in parallel** – both servers always run
- **Per-host protocol** – backend with certificate = HTTPS, without = HTTP
- **Certificate per virtual host** – ACME (Let's Encrypt), self-signed or manual collections
- **Configurable backends** via the admin interface
- **IP filtering** for internal services (CIDR-based, IPv4 + IPv6, multiple networks)
- **HTTP → HTTPS redirect** with ACME challenge forwarding
- **Automatic SSL certificate reload** on ACME renewal
- **Certificate expiry warning** in the log
- **HSTS** (Strict-Transport-Security)
- **WebSocket support** (e.g. for ioBroker Admin)
- **Dual-stack** IPv4 + IPv6
- **Change Origin** option

## Prerequisites

- **Node.js** >= 22
- **ioBroker** with js-controller >= 6.0.11
- **ACME adapter** for automatic SSL certificates (optional – also usable without certificates)
- The configured ports must be available (defaults: 80 for HTTP, 443 for HTTPS)

## Configuration

### Tab "General"

| Setting             | Default  | Description                                                                                          |
| ------------------- | -------- | ---------------------------------------------------------------------------------------------------- |
| HTTPS Port          | 443      | Port for HTTPS                                                                                       |
| HTTP Port           | 80       | Port for HTTP – backends without a certificate are served here; with certificate → redirect to HTTPS |
| ACME Adapter Port   | 0        | Internal port of the ACME adapter (0 = disabled)                                                     |
| Enable HSTS         | ✓        | Strict-Transport-Security header (HTTPS only)                                                        |
| HSTS max-age        | 31536000 | HSTS validity duration in seconds (1 year)                                                           |
| Include subdomains  | ✓        | Add `includeSubDomains` to the HSTS header (default: enabled)                                        |
| Check interval      | 1        | How often certificates are checked (hours)                                                           |
| Expiry warning      | 0        | Warn X days before expiry (0 = disabled)                                                             |
| Log security events | ✗        | Log denied access (IP filtering, WebSocket) as warning entries                                       |
| Log requests        | ✗        | Log every incoming request (IP, host, URL) as debug entries                                          |

### Tab "Backends"

Each backend defines a virtual host:

| Field                | Description                                                                                                                                                         |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Active**           | Enable/disable backend                                                                                                                                              |
| **Hostname**         | Domain that points to this server via DNS                                                                                                                           |
| **Target URL**       | Backend address (`http://IP:Port`)                                                                                                                                  |
| **Certificate**      | Certificate from `system.certificates`. **With certificate** = HTTPS + automatic HTTP→HTTPS redirect. **Without certificate** = HTTP only (no HTTPS for this host). |
| **Allowed Networks** | Comma-separated CIDR networks/IPs (e.g. `192.168.0.0/24, fd00::/8`). Empty = access from anywhere allowed. If set, the client IP must match one of the networks; localhost (`127.0.0.1`/`::1`) is not implicitly allowed. |
| **Change Origin**    | Rewrite the Host header to the target IP                                                                                                                            |

### Example Configuration

| Hostname               | Target URL              | Certificate                      | Allowed Networks             | Change Origin |
| ---------------------- | ----------------------- | -------------------------------- | ---------------------------- | ------------- |
| `website.example.com`  | `http://127.0.0.1:3000` | `acme`                           | –                            | ✗             |
| `iobroker.example.com` | `http://127.0.0.1:8081` | `default` (ioBroker self-signed) | `192.168.0.0/24`             | ✗             |
| `host.example.com`     | `http://192.168.0.1`    | _(no certificate)_               | `192.168.0.0/24, 10.0.0.0/8` | ✓             |

In this example:

- `website.example.com` → **HTTPS** with Let's Encrypt certificate, HTTP redirects to HTTPS
- `iobroker.example.com` → **HTTPS** with ioBroker default certificate (`default`), local network only
- `host.example.com` → **HTTP** (no certificate), local network only

## States

| State                          | Type    | Description                                     |
| ------------------------------ | ------- | ----------------------------------------------- |
| `info.connection`              | boolean | Proxy is running                                |
| `certificates.<name>.expires`  | string  | Expiry date of the certificate (per collection) |
| `certificates.<name>.daysLeft` | number  | Days until expiry (per collection)              |

Certificate states are created dynamically for each used certificate collection (e.g. `certificates.acme.daysLeft`, `certificates.default.expires`).

## ACME Adapter Configuration

The ACME adapter must run on a port other than 80, if the proxy runs on the default port 80.
ACME challenges are automatically forwarded by the proxy to the configured ACME port.

1. Set the ACME adapter port to **8080** (or any desired port)
2. Set the same value as the ACME adapter port in the proxy manager
3. Enter all desired domains in the ACME adapter

## Certificates

The adapter reads certificates from `system.certificates` and offers three types:

### 1. Individual Certificates by Naming Convention

These are certificates that the user can add manually through the ioBroker system settings. All key/certificate pairs stored in `system.certificates → native.certificates` can be used, provided they follow this naming convention:

| Key             | Content                                               |
| --------------- | ----------------------------------------------------- |
| `{name}Private` | Private key (PEM)                                     |
| `{name}Public`  | Certificate (PEM)                                     |
| `{name}Chained` | Full certificate chain (PEM, preferred over `Public`) |

The base name `{name}` is what appears in the dropdown and is stored in the config.

> **Example:** If ioBroker has stored the keys `myCertPrivate` and `myCertChained`,
> `myCert` will appear in the dropdown.

#### The ioBroker Default Certificate

The self-signed certificate shipped with ioBroker is stored under the names `defaultPrivate` and `defaultPublic` in `system.certificates`. It follows the same convention as any other certificate:

- Base name: **`default`**
- Appears in the dropdown as `default`
- Ideal for internal services that do not require a publicly signed certificate

### 2. ACME Collections

Let's Encrypt certificates automatically generated by the ACME adapter. They are stored in `system.certificates → native.collections` under the name assigned to the collection in the ACME adapter configuration. ACME challenges on port 80 are automatically forwarded by the proxy to the configured ACME port.

### Per-Host Protocol

The adapter decides **per backend** whether HTTPS or HTTP is used:

| Backend Certificate | HTTP Request           | HTTPS Request               |
| ------------------- | ---------------------- | --------------------------- |
| Set                 | 301 redirect → HTTPS   | Served with SNI certificate |
| Empty               | Served directly (HTTP) | 302 redirect → HTTP         |

Both servers run **in parallel**. Each backend can have its own certificate source. **SNI** (Server Name Indication) selects the backend's certificate during the TLS handshake.

Connections whose SNI hostname is not configured are rejected during the TLS handshake. Connections **without SNI** use the ioBroker default certificate; requests are then routed by the HTTP `Host` header. SNI and `Host` are not cross-checked; access control is enforced by the configured hostname allowlist and IP filtering, not by the certificate selected via SNI.

Certificate loading details are available in the debug log.

## Changelog
### **WORK IN PROGRESS**
- (lubepi) **FIXED**: Malformed `Host` headers (for example with `@` or path suffixes) are now rejected with HTTP 400 instead of being forwarded to backends
- (lubepi) **FIXED**: Hostnames matching inherited `Object.prototype` keys (such as `constructor`) are no longer treated as configured backends; they now receive the normal unknown-host response instead of triggering proxy errors/log flooding
- (lubepi) **FIXED**: Updated transitive production dependencies (`cross-spawn`, `node-forge`, `semver`) to address security advisories
- (lubepi) **FIXED**: HTTPS is available again after a certificate collection disappears briefly and returns with an unchanged PEM; the TLS context is now rebuilt during recovery instead of staying unavailable until renewal or restart
- (lubepi) **CHANGED**: The HTTPS server now uses exclusively the ioBroker default certificate (`default`) for its base TLS context; an invalid default certificate is no longer silently replaced by a backend certificate, so HTTPS remains unavailable when `default` cannot be loaded
- (lubepi) **CHANGED**: If no usable certificate collection can be loaded at startup, the adapter now terminates instead of staying alive without HTTP/HTTPS listeners; fix or recreate the ioBroker default certificate and restart the adapter
- (lubepi) **FIXED**: ACME challenge forwarding now only accepts paths of the form `/.well-known/acme-challenge/<token>` and rejects path traversal or encoded separators instead of forwarding every matching prefix to the ACME adapter
- (lubepi) **CHANGED**: Localhost (`127.0.0.1`/`::1`) is no longer allowed implicitly when `allowedNetworks` is configured; add it explicitly to the list if local access is needed. IP filtering is now applied before HTTP↔HTTPS redirects, so denied clients receive 403 instead of 301/302
- (lubepi) **CHANGED**: Invalid server/backend configurations now terminate at startup with a clear error instead of being silently tolerated: duplicate hostnames (case-insensitive), non-`http:`/`https:` target URLs, invalid ports (`httpPort: 0` no longer falls back to 80), invalid `certCheckHours`/`certWarnDays`/`hstsMaxAge` values and non-string certificate values. The admin UI now enforces `httpPort >= 1` and `acmePort <= 65535`
- (lubepi) **FIXED**: Stopping the adapter now closes active keep-alive connections and tracked WebSocket upgrade sockets so the process can terminate promptly and release its ports
- (lubepi) **CHANGED**: IP/CIDR parsing is now strict: malformed IPv4/IPv6 literals and invalid prefixes are rejected at startup instead of being silently interpreted. IPv4-mapped IPv6 CIDRs such as `::ffff:192.168.0.0/24` are normalized to the IPv4 prefix (here `/120`); ambiguous prefixes 33–95 are rejected
- (lubepi) **FIXED**: Certificate collections whose names contain dots or other special characters now use an encoded state ID (`cert_<hex>`) instead of creating malformed/nested ioBroker object paths; simple names (e.g. `acme`, `default`) keep their existing state IDs. Existing states for special-character names should be removed and recreated
- (lubepi) **CHANGED**: Request and proxy-error logs now omit query strings and fragments, and repeated identical non-transient proxy errors are logged at most once per minute (with a suppressed-message count) to avoid leaking tokens into logs and log flooding
- (lubepi) **ENHANCED**: Corrected README documentation for SNI/Host handling: connections without SNI use the ioBroker default certificate and requests are routed by the HTTP Host header; SNI and Host are not cross-checked
- (lubepi) **ENHANCED**: The HTTPS server now explicitly requires TLS 1.2 or newer (matching Node.js defaults; no behavior change for TLS 1.2+ clients)
- (lubepi) **CHANGED**: Added optional `hstsIncludeSubDomains` setting (default: true, preserving existing behavior); the HSTS header is now also sent on HTTPS 421 and 503 error responses
- (lubepi) **CHANGED**: All client-supplied forwarding headers (`X-Forwarded-*`, `Forwarded`, `X-Real-IP`, `X-Original-URL`, `X-Rewrite-URL`) are removed before proxying; only socket-derived `X-Forwarded-For/Proto/Host/Port` values added by the proxy reach backends. Clients that relied on custom forwarding headers must be adjusted
- (lubepi) **FIXED**: Certificate reload now also detects private key changes when the certificate PEM itself is unchanged
- (lubepi) **FIXED**: Suppressed spurious "Cannot report the used tcpPort ... Adapter stopped" warnings when the adapter stops immediately after startup
- (lubepi) **ENHANCED**: Extended integration test coverage for SNI/no-SNI behavior, WebSocket IP/protocol filtering, HTTP/HTTPS redirects and forwarding-header sanitization
- (lubepi) **ENHANCED**: Updated transitive development dependencies via non-breaking `npm audit fix` (remaining audit findings are dev-only in the test tooling chain and do not affect the published adapter)
- (lubepi) **ENHANCED**: Added a unit test suite for IPv4/IPv6/CIDR parsing, IPv4-mapped normalization and IP allowlist matching
- (lubepi) **ENHANCED**: Added unit tests for certificate collection recovery and private-key rotation detection

### 1.1.0 (2026-12-18)
- (@GermanBluefox) The used HTTP and HTTPS ports are reported to js-controller 8, which warns when a port is used twice

### 1.0.2 (2026-11-10)
- (lubepi) **FIXED**: Certificates issued by ACME adapter >= 5.0.0 can be loaded again – the certificate chain is now joined with line breaks (fixes #73)

### 1.0.1 (2026-10-16)
- (lubepi) **ENHANCED**: Added author email address to package metadata (fixes repository checker E4048)

### 1.0.0 (2026-07-07)
- (copilot) Adapter requires node.js >= 22 now

### 0.1.10 (2026-04-29)

- Harden error handling: certificate loading, renewal, cleanup and adapter teardown are now individually guarded so a single failure no longer aborts the entire operation
- Fix: register server `error`/`close` handlers before calling `listen()` (correct Node.js pattern)
- Code quality: remove inconsistent `typeof this.terminate` guards, rename misleading `certHashes` to `certPemCache`, fix template literal formatting

[Older changelogs can be found there](CHANGELOG_OLD.md)

## License

MIT License

Copyright (c) 2026 lubepi <lukas@piel.work>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
