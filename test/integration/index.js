/* global before, it */

const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const path = require('path');
const assert = require('node:assert/strict');
const { tests } = require('@iobroker/testing');

function getObject(harness, id) {
    return new Promise((resolve, reject) => {
        harness.objects.getObject(id, (err, obj) => {
            if (err) {
                return reject(err);
            }
            resolve(obj);
        });
    });
}

function setObject(harness, obj) {
    return new Promise((resolve, reject) => {
        harness.objects.setObject(obj._id, obj, err => {
            if (err) {
                return reject(err);
            }
            resolve(undefined);
        });
    });
}

/**
 * Waits until the adapter has logged a message matching the given pattern.
 *
 * @param harness - The test harness with access to the adapter logs
 * @param pattern - Text that must be contained in one of the log messages
 * @param timeoutMs - Maximum time to wait
 */
async function waitForLog(harness, pattern, timeoutMs = 15000) {
    const startedAt = Date.now();
    while (Date.now() - startedAt < timeoutMs) {
        if (harness.hasLog(pattern)) {
            return;
        }
        await new Promise(resolve => setTimeout(resolve, 100));
    }
    throw new Error(`Timed out waiting for log message: ${pattern}`);
}

/**
 * Writes the ioBroker default certificate plus an ACME-style certificate collection.
 *
 * @param harness - The test harness with access to the objects DB
 * @param chainFormat - `acme5` reproduces acme-client v5 (PEM blocks without trailing newline),
 * `acme4` reproduces the old `acme` package (every PEM block ends with a newline)
 */
async function prepareCertificates(harness, chainFormat = 'acme5') {
    const fixtureDir = path.join(__dirname, 'fixtures');
    const key = fs.readFileSync(path.join(fixtureDir, 'leaf.key'), 'utf8');
    const leaf = fs.readFileSync(path.join(fixtureDir, 'leaf.crt'), 'utf8').trimEnd();
    const ca = fs.readFileSync(path.join(fixtureDir, 'ca.crt'), 'utf8').trimEnd();

    const chain = chainFormat === 'acme4' ? [`${leaf}\n`, `${ca}\n`] : [leaf, ca];

    const certsObj = await getObject(harness, 'system.certificates');
    if (!certsObj) {
        throw new Error('system.certificates object not found');
    }

    certsObj.native = certsObj.native || {};
    certsObj.native.certificates = {
        ...(certsObj.native.certificates || {}),
        defaultPrivate: key,
        defaultPublic: leaf,
    };
    certsObj.native.collections = {
        ...(certsObj.native.collections || {}),
        acme: {
            key,
            cert: leaf,
            chain,
            domains: ['acme-test.local'],
        },
    };

    await setObject(harness, certsObj);
}

/**
 * Configures a backend using the `acme` collection, starts the adapter and asserts
 * that the certificate chain was accepted by tls.createSecureContext().
 *
 * @param harness - The test harness with access to the objects DB and adapter logs
 * @param options - Chain format, ports and backend target to use
 * @param options.chainFormat - `acme5` or `acme4`
 * @param options.httpsPort - Port for the HTTPS listener
 * @param options.httpPort - Port for the HTTP listener
 * @param options.target - Backend target URL
 */
async function assertAcmeChainIsUsable(harness, options) {
    await prepareCertificates(harness, options.chainFormat);

    await harness.changeAdapterConfig(harness.adapterName, {
        native: {
            httpsPort: options.httpsPort,
            httpPort: options.httpPort,
            backends: [
                {
                    enabled: true,
                    hostname: 'acme-test.local',
                    target: options.target,
                    allowedNetworks: '',
                    changeOrigin: false,
                    certificate: 'acme',
                },
            ],
        },
    });

    try {
        await harness.startAdapterAndWait();
        // startAdapterAndWait only waits for the alive state, which is set before onReady finished.
        await waitForLog(harness, 'HTTPS reverse proxy running');

        assert.equal(
            harness.hasLog('Failed to create TLS context'),
            false,
            `Unexpected TLS context error: ${JSON.stringify(harness.getLogs('error'))}`,
        );
        assert.equal(
            harness.hasLog('HTTPS disabled for host(s)'),
            false,
            `HTTPS was disabled unexpectedly: ${JSON.stringify(harness.getLogs('error'))}`,
        );
    } finally {
        await harness.stopAdapter();
    }
}

function requestResponse(port, hostHeader, secure = false, requestPath = '/', extraHeaders = {}, servername) {
    return new Promise((resolve, reject) => {
        const client = secure ? https : http;
        const req = client.request(
            {
                hostname: '127.0.0.1',
                port,
                path: requestPath,
                method: 'GET',
                servername: secure ? servername || hostHeader.split(':')[0] : undefined,
                rejectUnauthorized: false,
                headers: { Host: hostHeader, Connection: 'close', ...extraHeaders },
            },
            res => {
                res.resume();
                res.on('end', () => resolve({ statusCode: res.statusCode, headers: res.headers }));
            },
        );
        req.on('error', reject);
        req.end();
    });
}

async function requestStatus(port, hostHeader, secure = false, requestPath = '/') {
    return (await requestResponse(port, hostHeader, secure, requestPath)).statusCode;
}

function rawUpgrade(port, hostHeader) {
    return new Promise(resolve => {
        let settled = false;
        const socket = net.connect(port, '127.0.0.1', () => {
            socket.write(
                `GET / HTTP/1.1\r\nHost: ${hostHeader}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n`,
            );
        });
        let data = '';
        const finish = () => {
            if (settled) {
                return;
            }
            settled = true;
            socket.destroy();
            resolve(data);
        };
        socket.setTimeout(3000, finish);
        socket.on('data', chunk => {
            data += chunk.toString();
            if (data.includes('\r\n\r\n')) {
                finish();
            }
        });
        socket.on('close', finish);
        socket.on('error', finish);
    });
}

function waitForAdapterFailure(harness, timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
        const cleanup = () => {
            clearTimeout(timeoutHandle);
            harness.removeListener('failed', onFailed);
        };

        const onFailed = codeOrSignal => {
            cleanup();
            resolve(codeOrSignal);
        };

        const timeoutHandle = setTimeout(() => {
            cleanup();
            reject(new Error('Timed out while waiting for adapter failure'));
        }, timeoutMs);

        harness.on('failed', onFailed);

        void harness.startAdapter().catch(err => {
            cleanup();
            reject(err);
        });
    });
}

tests.integration(path.join(__dirname, '..', '..'), {
    defineAdditionalTests({ suite }) {
        suite('Fail-fast on invalid CIDR configuration', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it("terminates cleanly when CIDR contains multiple '/' separators", async function () {
                this.timeout(30000);

                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 18443,
                        httpPort: 18080,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'invalid-cidr.local',
                                target: 'http://127.0.0.1:3000',
                                allowedNetworks: '10.0.0.0/24/1',
                                changeOrigin: false,
                                certificate: '',
                            },
                        ],
                    },
                });

                const stopInfo = await waitForAdapterFailure(harness);
                assert.notEqual(stopInfo, undefined);
            });
        });

        suite('Fail-fast on malformed backend types', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('terminates cleanly when allowedNetworks is not a string', async function () {
                this.timeout(30000);

                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 19443,
                        httpPort: 19080,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'type-error.local',
                                target: 'http://127.0.0.1:3001',
                                allowedNetworks: { invalid: true },
                                changeOrigin: false,
                                certificate: '',
                            },
                        ],
                    },
                });

                const stopInfo = await waitForAdapterFailure(harness);
                assert.notEqual(stopInfo, undefined);
            });
        });

        suite('ACME certificate chain without trailing newlines (issue #73)', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('creates the TLS context for an ACME-style collection', async function () {
                this.timeout(60000);

                await assertAcmeChainIsUsable(harness, {
                    chainFormat: 'acme5',
                    httpsPort: 21443,
                    httpPort: 21080,
                    target: 'http://127.0.0.1:3002',
                });
            });
        });

        suite('ACME certificate chain from older ACME versions (issue #73)', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('creates the TLS context for a chain with trailing newlines', async function () {
                this.timeout(60000);

                await assertAcmeChainIsUsable(harness, {
                    chainFormat: 'acme4',
                    httpsPort: 22443,
                    httpPort: 22080,
                    target: 'http://127.0.0.1:3003',
                });
            });
        });

        suite('Host header validation', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('rejects malformed Host headers on HTTP and HTTPS', async function () {
                this.timeout(60000);

                await prepareCertificates(harness, 'acme5');
                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 23443,
                        httpPort: 23080,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'host-validation.local',
                                target: 'http://127.0.0.1:3010',
                                allowedNetworks: '',
                                changeOrigin: false,
                                certificate: '',
                            },
                        ],
                    },
                });

                try {
                    await harness.startAdapterAndWait();
                    await waitForLog(harness, 'HTTP server running');
                    await waitForLog(harness, 'HTTPS reverse proxy running');

                    assert.equal(
                        await requestStatus(23080, 'host-validation.local:80@evil.com'),
                        400,
                        'HTTPS/HTTP redirect request with @-suffix must be rejected',
                    );
                    assert.equal(
                        await requestStatus(23080, 'host-validation.local:80/evil.com'),
                        400,
                        'request with slash in Host must be rejected',
                    );
                    assert.equal(
                        await requestStatus(23443, 'host-validation.local:80@evil.com', true),
                        400,
                        'HTTPS request with malformed Host must be rejected',
                    );
                    assert.equal(
                        await requestStatus(23080, 'host-validation.local:80'),
                        502,
                        'valid Host with port must reach the proxy',
                    );
                } finally {
                    await harness.stopAdapter();
                }
            });
        });

        suite('Prototype-safe backend lookup', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('returns 404 for Host: constructor instead of treating it as a backend', async function () {
                this.timeout(60000);

                await prepareCertificates(harness, 'acme5');
                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 24443,
                        httpPort: 24080,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'prototype-test.local',
                                target: 'http://127.0.0.1:3011',
                                allowedNetworks: '',
                                changeOrigin: false,
                                certificate: '',
                            },
                        ],
                    },
                });

                try {
                    await harness.startAdapterAndWait();
                    await waitForLog(harness, 'HTTP server running');

                    assert.equal(await requestStatus(24080, 'constructor'), 404);
                    assert.equal(harness.hasLog('Must provide a proper URL as target'), false);
                } finally {
                    await harness.stopAdapter();
                }
            });
        });

        suite('Fail-fast on invalid default certificate', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('terminates instead of starting without HTTPS when default certificate is invalid', async function () {
                this.timeout(60000);

                await prepareCertificates(harness, 'acme5');

                const certsObj = await getObject(harness, 'system.certificates');
                const { privateKey } = crypto.generateKeyPairSync('rsa', {
                    modulusLength: 2048,
                    publicKeyEncoding: { type: 'spki', format: 'pem' },
                    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
                });
                certsObj.native.certificates.defaultPrivate = privateKey;
                await setObject(harness, certsObj);

                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 25443,
                        httpPort: 25080,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'default-cert-test.local',
                                target: 'http://127.0.0.1:3012',
                                allowedNetworks: '',
                                changeOrigin: false,
                                certificate: 'acme',
                            },
                        ],
                    },
                });

                const stopInfo = await waitForAdapterFailure(harness);
                assert.notEqual(stopInfo, undefined);
                assert.equal(harness.hasLog('HTTPS reverse proxy running'), false);
                assert.equal(harness.hasLog('Default certificate collection is unavailable'), true);
            });
        });

        suite('ACME challenge path validation', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('forwards valid challenge tokens and does not forward traversal paths', async function () {
                this.timeout(60000);

                await prepareCertificates(harness, 'acme5');

                const receivedPaths = [];
                const acmeServer = http.createServer((req, res) => {
                    receivedPaths.push(req.url);
                    res.writeHead(200);
                    res.end('acme-token');
                });
                await new Promise((resolve, reject) => {
                    acmeServer.once('error', reject);
                    acmeServer.listen(0, '127.0.0.1', resolve);
                });
                const acmePort = acmeServer.address().port;

                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 26443,
                        httpPort: 26080,
                        acmePort,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'acme-path.local',
                                target: 'http://127.0.0.1:3013',
                                allowedNetworks: '',
                                changeOrigin: false,
                                certificate: '',
                            },
                        ],
                    },
                });

                try {
                    await harness.startAdapterAndWait();
                    await waitForLog(harness, 'HTTP server running');

                    assert.equal(
                        await requestStatus(
                            26080,
                            'acme-path.local',
                            false,
                            '/.well-known/acme-challenge/valid_token-123',
                        ),
                        200,
                    );
                    assert.deepEqual(receivedPaths, ['/.well-known/acme-challenge/valid_token-123']);

                    assert.equal(
                        await requestStatus(26080, 'acme-path.local', false, '/.well-known/acme-challenge/../secret'),
                        502,
                    );
                    assert.equal(
                        await requestStatus(
                            26080,
                            'acme-path.local',
                            false,
                            '/.well-known/acme-challenge/%2e%2e/secret',
                        ),
                        502,
                    );
                    assert.deepEqual(receivedPaths, ['/.well-known/acme-challenge/valid_token-123']);
                } finally {
                    await harness.stopAdapter();
                    await new Promise(resolve => acmeServer.close(resolve));
                }
            });
        });

        suite('IP filtering', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('enforces configured networks for localhost and before redirects', async function () {
                this.timeout(60000);

                await prepareCertificates(harness, 'acme5');
                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 27443,
                        httpPort: 27080,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'restricted.local',
                                target: 'http://127.0.0.1:3014',
                                allowedNetworks: '10.0.0.0/8',
                                changeOrigin: false,
                                certificate: '',
                            },
                            {
                                enabled: true,
                                hostname: 'open.local',
                                target: 'http://127.0.0.1:3014',
                                allowedNetworks: '',
                                changeOrigin: false,
                                certificate: '',
                            },
                        ],
                    },
                });

                try {
                    await harness.startAdapterAndWait();
                    await waitForLog(harness, 'HTTP server running');
                    await waitForLog(harness, 'HTTPS reverse proxy running');

                    assert.equal(await requestStatus(27080, 'restricted.local'), 403);
                    assert.equal(await requestStatus(27443, 'restricted.local', true), 403);
                    assert.equal(await requestStatus(27080, 'open.local'), 502);
                } finally {
                    await harness.stopAdapter();
                }
            });
        });

        suite('Fail-fast on duplicate backend hostnames', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('terminates cleanly when two enabled backends share a hostname', async function () {
                this.timeout(30000);

                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 28443,
                        httpPort: 28090,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'duplicate.local',
                                target: 'http://127.0.0.1:3015',
                                allowedNetworks: '',
                                changeOrigin: false,
                                certificate: '',
                            },
                            {
                                enabled: true,
                                hostname: 'DUPLICATE.local',
                                target: 'http://127.0.0.1:3015',
                                allowedNetworks: '',
                                changeOrigin: false,
                                certificate: '',
                            },
                        ],
                    },
                });

                const stopInfo = await waitForAdapterFailure(harness);
                assert.notEqual(stopInfo, undefined);
                assert.equal(harness.hasLog('Duplicate hostname'), true);
            });
        });

        suite('Fail-fast on invalid server configuration', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('terminates when httpPort is 0 instead of falling back to port 80', async function () {
                this.timeout(30000);

                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 29443,
                        httpPort: 0,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'port-test.local',
                                target: 'http://127.0.0.1:3015',
                                allowedNetworks: '',
                                changeOrigin: false,
                                certificate: '',
                            },
                        ],
                    },
                });

                const stopInfo = await waitForAdapterFailure(harness);
                assert.notEqual(stopInfo, undefined);
                assert.equal(harness.hasLog('httpPort must be an integer'), true);
            });
        });

        suite('Fail-fast on unsupported target protocol', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('terminates when a target URL uses an unsupported protocol', async function () {
                this.timeout(30000);

                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 29444,
                        httpPort: 29091,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'protocol-test.local',
                                target: 'ftp://127.0.0.1:21',
                                allowedNetworks: '',
                                changeOrigin: false,
                                certificate: '',
                            },
                        ],
                    },
                });

                const stopInfo = await waitForAdapterFailure(harness);
                assert.notEqual(stopInfo, undefined);
                assert.equal(harness.hasLog('Unsupported target URL protocol'), true);
            });
        });

        suite('Fail-fast on malformed CIDR literals', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('terminates when a CIDR contains an empty IPv4 octet', async function () {
                this.timeout(30000);

                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 30444,
                        httpPort: 30081,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'cidr-format.local',
                                target: 'http://127.0.0.1:3016',
                                allowedNetworks: '192.168..0/24',
                                changeOrigin: false,
                                certificate: '',
                            },
                        ],
                    },
                });

                const stopInfo = await waitForAdapterFailure(harness);
                assert.notEqual(stopInfo, undefined);
                assert.equal(harness.hasLog('Invalid CIDR entry'), true);
            });
        });

        suite('IPv4-mapped CIDR normalization', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('treats ::ffff:<IPv4>/24 as an IPv4 /24 network', async function () {
                this.timeout(60000);

                await prepareCertificates(harness, 'acme5');
                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 30443,
                        httpPort: 30080,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'mapped.local',
                                target: 'http://127.0.0.1:3016',
                                allowedNetworks: '::ffff:192.168.0.0/24',
                                changeOrigin: false,
                                certificate: '',
                            },
                            {
                                enabled: true,
                                hostname: 'local.local',
                                target: 'http://127.0.0.1:3016',
                                allowedNetworks: '127.0.0.0/8',
                                changeOrigin: false,
                                certificate: '',
                            },
                        ],
                    },
                });

                try {
                    await harness.startAdapterAndWait();
                    await waitForLog(harness, 'HTTP server running');

                    assert.equal(await requestStatus(30080, 'mapped.local'), 403);
                    assert.equal(await requestStatus(30080, 'local.local'), 502);
                } finally {
                    await harness.stopAdapter();
                }
            });
        });

        suite('Certificate state ID encoding', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('encodes collection names containing dots in state IDs', async function () {
                this.timeout(60000);

                await prepareCertificates(harness, 'acme5');
                const certsObj = await getObject(harness, 'system.certificates');
                certsObj.native.collections['acme.test'] = certsObj.native.collections.acme;
                await setObject(harness, certsObj);

                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 31443,
                        httpPort: 31080,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'encoded-cert.local',
                                target: 'http://127.0.0.1:3017',
                                allowedNetworks: '',
                                changeOrigin: false,
                                certificate: 'acme.test',
                            },
                        ],
                    },
                });

                try {
                    await harness.startAdapterAndWait();
                    await waitForLog(harness, 'HTTP server running');

                    const stateId = `cert_${Buffer.from('acme.test', 'utf8').toString('hex')}`;
                    const state = await getObject(harness, `${harness.adapterName}.0.certificates.${stateId}.daysLeft`);
                    assert.ok(state, 'encoded certificate state must exist');
                    assert.equal(state.type, 'state');
                } finally {
                    await harness.stopAdapter();
                }
            });
        });

        suite('Log redaction', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('does not log query strings from requests', async function () {
                this.timeout(60000);

                await prepareCertificates(harness, 'acme5');
                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 32443,
                        httpPort: 32080,
                        logRequests: true,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'log-test.local',
                                target: 'http://127.0.0.1:3018',
                                allowedNetworks: '',
                                changeOrigin: false,
                                certificate: '',
                            },
                        ],
                    },
                });

                try {
                    await harness.startAdapterAndWait();
                    await waitForLog(harness, 'HTTP server running');

                    assert.equal(await requestStatus(32080, 'log-test.local', false, '/path?token=secret-123'), 502);
                    await waitForLog(harness, '-> HTTP log-test.local/path');
                    assert.equal(harness.hasLog('secret-123'), false);
                } finally {
                    await harness.stopAdapter();
                }
            });
        });

        suite('HSTS header', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('honors hstsIncludeSubDomains and sends HSTS on 403/421/503 responses', async function () {
                this.timeout(90000);

                await prepareCertificates(harness, 'acme5');
                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 33443,
                        httpPort: 33080,
                        enableHSTS: true,
                        hstsMaxAge: 1234,
                        hstsIncludeSubDomains: false,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'hsts-cert.local',
                                target: 'http://127.0.0.1:3019',
                                allowedNetworks: '10.0.0.0/8',
                                changeOrigin: false,
                                certificate: 'acme',
                            },
                            {
                                enabled: true,
                                hostname: 'hsts-missing.local',
                                target: 'http://127.0.0.1:3019',
                                allowedNetworks: '',
                                changeOrigin: false,
                                certificate: 'missing-cert',
                            },
                        ],
                    },
                });

                try {
                    await harness.startAdapterAndWait();
                    await waitForLog(harness, 'HTTPS reverse proxy running');

                    const denied = await requestResponse(33443, 'hsts-cert.local', true);
                    assert.equal(denied.statusCode, 403);
                    assert.equal(denied.headers['strict-transport-security'], 'max-age=1234');

                    const misdirected = await requestResponse(33443, 'unknown.local', true, '/', {}, 'hsts-cert.local');
                    assert.equal(misdirected.statusCode, 421);
                    assert.equal(misdirected.headers['strict-transport-security'], 'max-age=1234');

                    const unavailable = await requestResponse(
                        33443,
                        'hsts-missing.local',
                        true,
                        '/',
                        {},
                        'hsts-cert.local',
                    );
                    assert.equal(unavailable.statusCode, 503);
                    assert.equal(unavailable.headers['strict-transport-security'], 'max-age=1234');
                } finally {
                    await harness.stopAdapter();
                }
            });
        });

        suite('Forwarding header sanitization', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('removes client-supplied forwarding headers before proxying', async function () {
                this.timeout(60000);

                await prepareCertificates(harness, 'acme5');

                let capturedHeaders = null;
                const backendServer = http.createServer((req, res) => {
                    capturedHeaders = { ...req.headers };
                    res.writeHead(200);
                    res.end('ok');
                });
                await new Promise((resolve, reject) => {
                    backendServer.once('error', reject);
                    backendServer.listen(0, '127.0.0.1', resolve);
                });
                const backendPort = backendServer.address().port;

                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 34443,
                        httpPort: 34080,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'headers-test.local',
                                target: `http://127.0.0.1:${backendPort}`,
                                allowedNetworks: '',
                                changeOrigin: false,
                                certificate: '',
                            },
                        ],
                    },
                });

                try {
                    await harness.startAdapterAndWait();
                    await waitForLog(harness, 'HTTP server running');

                    const response = await requestResponse(34080, 'headers-test.local', false, '/', {
                        'X-Forwarded-For': '198.51.100.7',
                        'X-Forwarded-Proto': 'https',
                        'X-Forwarded-Host': 'evil.example',
                        'X-Forwarded-Port': '443',
                        'X-Forwarded-Prefix': '/evil',
                        'X-Forwarded-Ssl': 'on',
                        Forwarded: 'for=198.51.100.7;proto=https',
                        'X-Real-IP': '198.51.100.7',
                        'X-Original-URL': '/evil',
                        'X-Rewrite-URL': '/evil',
                    });
                    assert.equal(response.statusCode, 200);
                    assert.ok(capturedHeaders, 'backend must have received the request');

                    assert.notEqual(capturedHeaders['x-forwarded-for'], '198.51.100.7');
                    assert.ok(capturedHeaders['x-forwarded-for'].endsWith('127.0.0.1'));
                    assert.equal(capturedHeaders['x-forwarded-proto'], 'http');
                    assert.equal(capturedHeaders['x-forwarded-host'], 'headers-test.local');
                    assert.notEqual(capturedHeaders['x-forwarded-port'], '443');
                    assert.equal(capturedHeaders['x-forwarded-prefix'], undefined);
                    assert.equal(capturedHeaders['x-forwarded-ssl'], undefined);
                    assert.equal(capturedHeaders.forwarded, undefined);
                    assert.equal(capturedHeaders['x-real-ip'], undefined);
                    assert.equal(capturedHeaders['x-original-url'], undefined);
                    assert.equal(capturedHeaders['x-rewrite-url'], undefined);
                } finally {
                    await harness.stopAdapter();
                    if (typeof backendServer.closeAllConnections === 'function') {
                        backendServer.closeAllConnections();
                    }
                    await new Promise(resolve => backendServer.close(resolve));
                }
            });
        });

        suite('SNI and no-SNI behavior', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('routes no-SNI connections by Host and rejects unknown SNI', async function () {
                this.timeout(60000);

                await prepareCertificates(harness, 'acme5');
                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 35443,
                        httpPort: 35080,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'sni-test.local',
                                target: 'http://127.0.0.1:3020',
                                allowedNetworks: '',
                                changeOrigin: false,
                                certificate: 'acme',
                            },
                        ],
                    },
                });

                try {
                    await harness.startAdapterAndWait();
                    await waitForLog(harness, 'HTTPS reverse proxy running');

                    const noSniResult = await new Promise((resolve, reject) => {
                        const req = https.request(
                            {
                                hostname: '127.0.0.1',
                                port: 35443,
                                path: '/',
                                method: 'GET',
                                rejectUnauthorized: false,
                                headers: { Host: 'sni-test.local', Connection: 'close' },
                            },
                            res => {
                                res.resume();
                                res.on('end', () => resolve({ statusCode: res.statusCode }));
                            },
                        );
                        req.on('error', reject);
                        req.end();
                    });
                    assert.equal(noSniResult.statusCode, 502);

                    const unknownSniError = await new Promise(resolve => {
                        const req = https.request(
                            {
                                hostname: '127.0.0.1',
                                port: 35443,
                                path: '/',
                                method: 'GET',
                                servername: 'unknown.local',
                                rejectUnauthorized: false,
                                headers: { Host: 'sni-test.local', Connection: 'close' },
                            },
                            res => {
                                res.resume();
                                resolve(null);
                            },
                        );
                        req.on('error', err => resolve(err));
                        req.end();
                    });
                    assert.ok(unknownSniError, 'unknown SNI must fail the TLS handshake');
                } finally {
                    await harness.stopAdapter();
                }
            });
        });

        suite('WebSocket filtering', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('forwards allowed upgrades and rejects IP-filtered or protocol-mismatched ones', async function () {
                this.timeout(60000);

                await prepareCertificates(harness, 'acme5');

                let upgradeCount = 0;
                const wsBackendSockets = new Set();
                const wsBackend = http.createServer();
                wsBackend.on('upgrade', (req, socket) => {
                    upgradeCount++;
                    wsBackendSockets.add(socket);
                    socket.once('close', () => wsBackendSockets.delete(socket));
                    socket.write(
                        'HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n',
                    );
                });
                await new Promise((resolve, reject) => {
                    wsBackend.once('error', reject);
                    wsBackend.listen(0, '127.0.0.1', resolve);
                });
                const wsBackendPort = wsBackend.address().port;

                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 36443,
                        httpPort: 36080,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'ws-open.local',
                                target: `http://127.0.0.1:${wsBackendPort}`,
                                allowedNetworks: '',
                                changeOrigin: false,
                                certificate: '',
                            },
                            {
                                enabled: true,
                                hostname: 'ws-restricted.local',
                                target: `http://127.0.0.1:${wsBackendPort}`,
                                allowedNetworks: '10.0.0.0/8',
                                changeOrigin: false,
                                certificate: '',
                            },
                            {
                                enabled: true,
                                hostname: 'ws-cert.local',
                                target: `http://127.0.0.1:${wsBackendPort}`,
                                allowedNetworks: '',
                                changeOrigin: false,
                                certificate: 'acme',
                            },
                        ],
                    },
                });

                try {
                    await harness.startAdapterAndWait();
                    await waitForLog(harness, 'HTTP server running');

                    const openResponse = await rawUpgrade(36080, 'ws-open.local');
                    assert.ok(openResponse.includes('101 Switching Protocols'));
                    assert.equal(upgradeCount, 1);

                    const restrictedResponse = await rawUpgrade(36080, 'ws-restricted.local');
                    assert.equal(restrictedResponse.includes('101'), false);

                    const certResponse = await rawUpgrade(36080, 'ws-cert.local');
                    assert.equal(certResponse.includes('101'), false);
                    assert.equal(upgradeCount, 1);
                } finally {
                    await harness.stopAdapter();
                    for (const socket of wsBackendSockets) {
                        socket.destroy();
                    }
                    if (typeof wsBackend.closeAllConnections === 'function') {
                        wsBackend.closeAllConnections();
                    }
                    await new Promise(resolve => wsBackend.close(resolve));
                }
            });
        });

        suite('Protocol redirects', getHarness => {
            let harness;

            before(() => {
                harness = getHarness();
            });

            it('redirects between HTTP and HTTPS and enforces IP filtering first', async function () {
                this.timeout(60000);

                await prepareCertificates(harness, 'acme5');
                await harness.changeAdapterConfig(harness.adapterName, {
                    native: {
                        httpsPort: 37443,
                        httpPort: 37080,
                        backends: [
                            {
                                enabled: true,
                                hostname: 'redirect-cert.local',
                                target: 'http://127.0.0.1:3022',
                                allowedNetworks: '',
                                changeOrigin: false,
                                certificate: 'acme',
                            },
                            {
                                enabled: true,
                                hostname: 'redirect-http.local',
                                target: 'http://127.0.0.1:3022',
                                allowedNetworks: '',
                                changeOrigin: false,
                                certificate: '',
                            },
                            {
                                enabled: true,
                                hostname: 'redirect-restricted.local',
                                target: 'http://127.0.0.1:3022',
                                allowedNetworks: '10.0.0.0/8',
                                changeOrigin: false,
                                certificate: 'acme',
                            },
                        ],
                    },
                });

                try {
                    await harness.startAdapterAndWait();
                    await waitForLog(harness, 'HTTP server running');
                    await waitForLog(harness, 'HTTPS reverse proxy running');

                    const httpToHttps = await requestResponse(37080, 'redirect-cert.local', false, '/foo?x=1');
                    assert.equal(httpToHttps.statusCode, 301);
                    assert.equal(httpToHttps.headers.location, 'https://redirect-cert.local:37443/foo?x=1');

                    const restricted = await requestResponse(37080, 'redirect-restricted.local');
                    assert.equal(restricted.statusCode, 403);

                    const httpsToHttp = await requestResponse(37443, 'redirect-http.local', true, '/foo');
                    assert.equal(httpsToHttp.statusCode, 302);
                    assert.equal(httpsToHttp.headers.location, 'http://redirect-http.local:37080/foo');
                } finally {
                    await harness.stopAdapter();
                }
            });
        });
    },
});
