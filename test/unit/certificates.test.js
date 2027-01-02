/* global describe, it */

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');

const adapterCorePath = require.resolve('@iobroker/adapter-core');
require.cache[adapterCorePath] = {
    id: adapterCorePath,
    filename: adapterCorePath,
    loaded: true,
    exports: { Adapter: class {} },
};

const { SimpleProxyManager } = require('../../main');

const fixtureDir = path.join(__dirname, '..', 'integration', 'fixtures');
const leafKey = fs.readFileSync(path.join(fixtureDir, 'leaf.key'), 'utf8');
const leafCert = fs.readFileSync(path.join(fixtureDir, 'leaf.crt'), 'utf8');

function createAdapter() {
    const adapter = Object.create(SimpleProxyManager.prototype);
    adapter.backends = Object.create(null);
    adapter.certContexts = Object.create(null);
    adapter.certPemCache = Object.create(null);
    adapter.invalidCertHosts = new Set();
    adapter.httpsServer = null;
    adapter.config = { certWarnDays: 0 };
    adapter.log = { debug() {}, info() {}, warn() {}, error() {} };
    adapter.setStateAsync = async () => {};
    adapter.currentCertsObj = null;
    adapter.getForeignObjectAsync = async () => adapter.currentCertsObj;
    return adapter;
}

function makeCertsObj(options = {}) {
    const { includeAcme = true, acmeKey = leafKey, acmeCert = leafCert } = options;
    const collections = {};
    if (includeAcme) {
        collections.acme = { key: acmeKey, cert: acmeCert };
    }
    return {
        _id: 'system.certificates',
        native: {
            certificates: {
                defaultPrivate: leafKey,
                defaultPublic: leafCert,
            },
            collections,
        },
    };
}

describe('SimpleProxyManager certificate renewal', () => {
    it('rebuilds the TLS context after a certificate collection recovers with unchanged PEM', async () => {
        const adapter = createAdapter();
        adapter.backends['recover.local'] = { certificate: 'acme' };
        adapter.certPemCache.acme = SimpleProxyManager.getCertificateCacheValue({
            key: leafKey,
            cert: leafCert,
        });
        adapter.certPemCache.default = SimpleProxyManager.getCertificateCacheValue({
            key: leafKey,
            cert: leafCert,
        });
        const oldContext = tls.createSecureContext({ key: leafKey, cert: leafCert });
        adapter.certContexts['recover.local'] = oldContext;

        adapter.currentCertsObj = makeCertsObj({ includeAcme: false });
        await adapter.checkCertificateRenewal();
        assert.equal(adapter.invalidCertHosts.has('recover.local'), true);
        assert.equal(adapter.certContexts['recover.local'], undefined);

        adapter.currentCertsObj = makeCertsObj({ includeAcme: true });
        await adapter.checkCertificateRenewal();
        assert.equal(adapter.invalidCertHosts.has('recover.local'), false);
        assert.ok(adapter.certContexts['recover.local']);
        assert.notEqual(adapter.certContexts['recover.local'], oldContext);
    });

    it('reloads when only the private key changes while the certificate PEM stays the same', async () => {
        const adapter = createAdapter();
        adapter.backends['rotate.local'] = { certificate: 'acme' };
        adapter.certPemCache.acme = SimpleProxyManager.getCertificateCacheValue({
            key: leafKey,
            cert: leafCert,
        });
        adapter.certPemCache.default = SimpleProxyManager.getCertificateCacheValue({
            key: leafKey,
            cert: leafCert,
        });
        const oldContext = { marker: 'old' };
        const newContext = { marker: 'new' };
        adapter.certContexts['rotate.local'] = oldContext;
        adapter.currentCertsObj = makeCertsObj({
            includeAcme: true,
            acmeKey: 'rotated-private-key',
            acmeCert: leafCert,
        });

        const originalCreateSecureContext = tls.createSecureContext;
        let createCalls = 0;
        tls.createSecureContext = () => {
            createCalls++;
            return newContext;
        };
        try {
            await adapter.checkCertificateRenewal();
        } finally {
            tls.createSecureContext = originalCreateSecureContext;
        }

        assert.equal(createCalls, 1);
        assert.equal(adapter.certContexts['rotate.local'], newContext);
        assert.equal(
            adapter.certPemCache.acme,
            SimpleProxyManager.getCertificateCacheValue({ key: 'rotated-private-key', cert: leafCert }),
        );
    });

    it('does not recreate the TLS context when key and certificate are unchanged', async () => {
        const adapter = createAdapter();
        adapter.backends['steady.local'] = { certificate: 'acme' };
        adapter.certPemCache.acme = SimpleProxyManager.getCertificateCacheValue({
            key: leafKey,
            cert: leafCert,
        });
        adapter.certPemCache.default = SimpleProxyManager.getCertificateCacheValue({
            key: leafKey,
            cert: leafCert,
        });
        const context = { marker: 'steady' };
        adapter.certContexts['steady.local'] = context;
        adapter.currentCertsObj = makeCertsObj({ includeAcme: true });

        const originalCreateSecureContext = tls.createSecureContext;
        let createCalls = 0;
        tls.createSecureContext = () => {
            createCalls++;
            return { marker: 'recreated' };
        };
        try {
            await adapter.checkCertificateRenewal();
        } finally {
            tls.createSecureContext = originalCreateSecureContext;
        }

        assert.equal(createCalls, 0);
        assert.equal(adapter.certContexts['steady.local'], context);
    });
});
