'use strict';

const utils = require('@iobroker/adapter-core');
const https = require('node:https');
const http = require('node:http');
const httpProxy = require('http-proxy');
const tls = require('node:tls');
const crypto = require('node:crypto');

/** Feature flag of js-controller 8+, which keeps the used resources (ports, serial ports, ...) per host */
const USED_RESOURCES_FEATURE = 'CONTROLLER_USED_RESOURCES';

/** Minimum interval between repeated identical proxy error log entries */
const PROXY_ERROR_LOG_INTERVAL_MS = 60000;

/**
 * Report a resource this instance uses to js-controller, which lists it per host and warns when it is used twice.
 * Does nothing on a js-controller without the registry.
 *
 * @param {ioBroker.Adapter} adapter the adapter instance
 * @param {'tcpPort' | 'udpPort' | 'serialPort'} type the resource type
 * @param {Record<string, string | number>} data the resource, e.g. { port: 8080, bind: '0.0.0.0' } or { port: '/dev/ttyUSB0' }
 * @returns {Promise<boolean>} true if js-controller registered it
 */
async function registerUsedResource(adapter, type, data) {
    if (adapter.stopping) {
        return false;
    }
    if (
        typeof adapter.registerUsedResource !== 'function' ||
        typeof adapter.supportsFeature !== 'function' ||
        !adapter.supportsFeature(USED_RESOURCES_FEATURE)
    ) {
        return false;
    }
    try {
        await adapter.registerUsedResource(type, data);
        return true;
    } catch (err) {
        if (!adapter.stopping) {
            adapter.log.warn(`Cannot report the used ${type} ${JSON.stringify(data)} to js-controller: ${err.message}`);
        }
        return false;
    }
}

class SimpleProxyManager extends utils.Adapter {
    constructor(options) {
        super({
            ...options,
            name: 'simple-proxy-manager',
        });
        this.on('ready', this.onReady.bind(this));
        this.on('message', this.onMessage.bind(this));
        this.on('unload', this.onUnload.bind(this));

        this.httpsServer = null;
        this.httpServer = null;
        this.proxy = null;
        this.certCheckInterval = null;
        this.activeSockets = new Set();
        this.proxyErrorLogLimiter = new Map();
        this.certContexts = Object.create(null); // hostname -> tls.SecureContext
        this.certPemCache = Object.create(null); // collectionName -> key + cert PEM (change detection)
        this.invalidCertHosts = new Set(); // hostnames with configured but unavailable certificate
        this.httpsListening = false;
        this.httpListening = false;
        this.stopping = false;
        this.backends = Object.create(null);
        this.hstsHeader = null;
    }

    // ============ ADAPTER STARTUP ============

    /**
     * Validates server-level numeric configuration values.
     *
     * @param config - Adapter configuration
     * @returns Error message or null if valid
     */
    validateServerConfig(config) {
        const ports = [
            { name: 'httpsPort', value: config.httpsPort, min: 1 },
            { name: 'httpPort', value: config.httpPort, min: 1 },
            { name: 'acmePort', value: config.acmePort, min: 0 },
        ];
        for (const { name, value, min } of ports) {
            if (value === undefined || value === null) {
                continue;
            }
            if (!Number.isInteger(value) || value < min || value > 65535) {
                return `Configuration error: ${name} must be an integer between ${min} and 65535 (received ${JSON.stringify(value)}).`;
            }
        }
        if (
            config.certCheckHours !== undefined &&
            config.certCheckHours !== null &&
            (!Number.isFinite(config.certCheckHours) || config.certCheckHours <= 0)
        ) {
            return `Configuration error: certCheckHours must be a positive number (received ${JSON.stringify(config.certCheckHours)}).`;
        }
        if (
            config.certWarnDays !== undefined &&
            config.certWarnDays !== null &&
            (!Number.isFinite(config.certWarnDays) || config.certWarnDays < 0)
        ) {
            return `Configuration error: certWarnDays must be a non-negative number (received ${JSON.stringify(config.certWarnDays)}).`;
        }
        if (
            config.hstsMaxAge !== undefined &&
            config.hstsMaxAge !== null &&
            (!Number.isSafeInteger(config.hstsMaxAge) || config.hstsMaxAge < 0)
        ) {
            return `Configuration error: hstsMaxAge must be a non-negative integer (received ${JSON.stringify(config.hstsMaxAge)}).`;
        }
        if (
            config.hstsIncludeSubDomains !== undefined &&
            config.hstsIncludeSubDomains !== null &&
            typeof config.hstsIncludeSubDomains !== 'boolean'
        ) {
            return `Configuration error: hstsIncludeSubDomains must be a boolean (received ${JSON.stringify(config.hstsIncludeSubDomains)}).`;
        }
        return null;
    }

    async onReady() {
        try {
            const config = this.config;

            const configError = this.validateServerConfig(config);
            if (configError) {
                this.log.error(configError);
                this.terminate(configError);
                return;
            }

            // Load backends from configuration
            if (!config.backends || config.backends.length === 0) {
                this.log.warn('No backends configured – adapter waiting for configuration');
                return;
            }

            const seenHostnames = new Set();

            for (const entry of config.backends) {
                if (!entry.enabled) {
                    continue;
                }

                // Hostname and target URL are required fields
                if (!entry.hostname) {
                    this.log.error('Configuration error: A backend has no hostname – please check the configuration.');
                    this.terminate('Invalid configuration: hostname missing');
                    return;
                }

                // Validate hostname (RFC 1123)
                if (!SimpleProxyManager.isValidHostname(entry.hostname)) {
                    this.log.error(`Configuration error: Invalid hostname "${entry.hostname}".`);
                    this.log.error('Allowed: letters, digits, hyphens and dots. No port suffix, max. 253 characters.');
                    this.terminate(`Invalid configuration: hostname "${entry.hostname}"`);
                    return;
                }

                const hostname = entry.hostname.toLowerCase();
                if (seenHostnames.has(hostname)) {
                    this.log.error(
                        `Configuration error: Duplicate hostname "${entry.hostname}" in backend configuration.`,
                    );
                    this.terminate(`Invalid configuration: duplicate hostname "${entry.hostname}"`);
                    return;
                }
                seenHostnames.add(hostname);

                if (!entry.target) {
                    this.log.error(
                        `Configuration error: Backend "${entry.hostname}" has no target (target URL missing).`,
                    );
                    this.terminate(`Invalid configuration: target URL missing for ${entry.hostname}`);
                    return;
                }

                // Validate target URL
                let targetUrl;
                try {
                    targetUrl = new URL(entry.target);
                } catch {
                    this.log.error(`Configuration error: Invalid target URL for "${entry.hostname}": ${entry.target}`);
                    this.terminate(`Invalid configuration: target URL for ${entry.hostname}`);
                    return;
                }
                if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
                    this.log.error(
                        `Configuration error: Unsupported target URL protocol for "${entry.hostname}": ${targetUrl.protocol} (only http: and https: are allowed).`,
                    );
                    this.terminate(`Invalid configuration: unsupported target protocol for ${entry.hostname}`);
                    return;
                }

                if (
                    entry.certificate !== undefined &&
                    entry.certificate !== null &&
                    typeof entry.certificate !== 'string'
                ) {
                    this.log.error(
                        `Configuration error: Backend "${entry.hostname}" has an invalid certificate value (expected a string).`,
                    );
                    this.terminate(`Invalid configuration: certificate value for ${entry.hostname}`);
                    return;
                }

                // allowedNetworks: comma-separated string → array
                let networks = [];
                if (entry.allowedNetworks) {
                    if (typeof entry.allowedNetworks !== 'string') {
                        const receivedType = Array.isArray(entry.allowedNetworks)
                            ? 'array'
                            : typeof entry.allowedNetworks;
                        this.log.error(
                            `Configuration error: Backend "${entry.hostname}" has invalid allowedNetworks type (${receivedType}). Expected a comma-separated string.`,
                        );
                        this.terminate(`Invalid configuration: allowedNetworks type for ${entry.hostname}`);
                        return;
                    }
                    networks = entry.allowedNetworks
                        .split(',')
                        .map(s => s.trim())
                        .filter(Boolean);
                }

                // Parse CIDR networks – invalid entries terminate the adapter
                const parsedNetworks = [];
                for (const cidr of networks) {
                    const parsed = SimpleProxyManager.parseCIDR(cidr);
                    if (parsed === null) {
                        this.log.error(
                            `Configuration error: Invalid CIDR entry "${cidr}" for backend "${entry.hostname}".`,
                        );
                        this.log.error('Without valid IP filtering all IPs would be allowed – adapter is stopping.');
                        this.terminate(`Invalid configuration: CIDR "${cidr}" for ${entry.hostname}`);
                        return;
                    }
                    parsedNetworks.push(parsed);
                }

                this.backends[hostname] = {
                    target: entry.target,
                    allowedNetworks: networks,
                    parsedNetworks: parsedNetworks,
                    changeOrigin: !!entry.changeOrigin,
                    certificate: entry.certificate || '',
                };
            }

            if (Object.keys(this.backends).length === 0) {
                this.log.warn('No active backends configured');
                return;
            }

            // Prepare HSTS header (only relevant for HTTPS backends)
            if (config.enableHSTS) {
                const includeSubDomains = config.hstsIncludeSubDomains !== false;
                this.hstsHeader = `max-age=${config.hstsMaxAge ?? 31536000}${includeSubDomains ? '; includeSubDomains' : ''}`;
            }

            // Check ioBroker default certificate (mandatory prerequisite)
            const certsObj = await this.getForeignObjectAsync('system.certificates');
            const sysCerts = (certsObj && certsObj.native && certsObj.native.certificates) || {};
            if (!sysCerts.defaultPrivate || !(sysCerts.defaultPublic || sysCerts.defaultChained)) {
                this.log.error('=== ioBroker default certificate missing! ===');
                this.log.error(
                    'The adapter requires the ioBroker default certificate (defaultPrivate + defaultPublic).',
                );
                this.log.error('Please create it with: iobroker cert create');
                this.log.error('Adapter is stopping.');
                this.terminate('ioBroker default certificate missing');
                return;
            }

            // Load SSL certificates
            const sslOptions = await this.loadAllCertificates();
            if (sslOptions === null) {
                this.terminate('No usable certificate collection available');
                return;
            }

            // Start proxy (HTTP + HTTPS)
            this.startProxy(sslOptions);
        } catch (e) {
            const message = e && e.message ? e.message : String(e);
            this.log.error(`Unhandled startup error: ${message}`);
            this.terminate(`Unhandled startup error: ${message}`);
        }
    }

    // ============ SSL CERTIFICATES FROM IOBROKER ============

    /**
     * Resolves a certificate source from system.certificates.
     * Supports:
     * - Named certificates following the convention: {baseName}Private (key),
     * {baseName}Chained or {baseName}Public (cert) – checked first.
     * Also applies to the ioBroker default certificate (base name: "default")
     * - ACME-style collections: key (PEM) + chain[] (PEM array)
     * - Reference-style collections: key/cert point to names in native.certificates
     *
     * @param collectionName - Name of the certificate collection to resolve
     * @param certsObj - The system.certificates object from ioBroker
     */
    resolveCertCollection(collectionName, certsObj) {
        const collections = certsObj.native.collections || {};
        const certificates = certsObj.native.certificates || {};

        // Named certificates: {baseName}Private / {baseName}Chained / {baseName}Public
        // Also applies to the ioBroker default certificate (base name: "default")
        const namedKey = certificates[`${collectionName}Private`];
        const namedCert = certificates[`${collectionName}Chained`] || certificates[`${collectionName}Public`];
        if (namedKey && namedCert) {
            return { key: namedKey, cert: namedCert, tsExpires: null, domains: [] };
        }

        if (!collections[collectionName]) {
            return null;
        }

        const coll = collections[collectionName];
        let key, cert;

        if (coll.chain && Array.isArray(coll.chain) && coll.chain.length > 0) {
            // ACME-style: key is PEM directly, chain is array of PEM certificates
            // Join with newlines: acme-client v5 (ACME adapter >= 5.0.0) returns PEM blocks
            // without a trailing newline, so concatenating them directly produces
            // "PEM routines::bad end line" in OpenSSL.
            key = coll.key;
            cert = coll.chain.join('\n');
        } else {
            // Reference-style: key/cert are names pointing to native.certificates
            key = certificates[coll.key] || coll.key;
            cert = certificates[coll.cert] || coll.cert;
        }

        if (!key || !cert) {
            return null;
        }

        return {
            key,
            cert,
            tsExpires: coll.tsExpires || null,
            domains: coll.domains || [],
        };
    }

    /**
     * Loads all certificates required by the configured backends plus the
     * ioBroker default certificate. Creates TLS SecureContexts for SNI,
     * removes stale per-certificate states from previous configurations,
     * and writes fresh expiry states for each loaded certificate.
     * Returns the SSL options for the default HTTPS server, or null on failure.
     */
    async loadAllCertificates() {
        try {
            const obj = await this.getForeignObjectAsync('system.certificates');
            if (!obj || !obj.native) {
                this.log.error('system.certificates not found');
                return null;
            }

            // Log available ACME/named collections from system.certificates
            const availableCollections = Object.keys(obj.native.collections || {});
            this.log.debug(`Available certificate collections: ${availableCollections.join(', ')}`);

            // Collect all collection names used by backends
            const usedCollections = new Set();
            for (const backend of Object.values(this.backends)) {
                if (backend.certificate) {
                    usedCollections.add(backend.certificate);
                }
            }

            // ioBroker default certificate (always "default")
            const defaultCertName = 'default';
            usedCollections.add(defaultCertName);
            const usedStateIds = new Set(
                [...usedCollections].map(collName => SimpleProxyManager.getCertificateStateId(collName)),
            );

            // Remove states for certificates no longer assigned to any backend
            const existingChannels = await this.getChannelsOfAsync('certificates');
            for (const channel of existingChannels || []) {
                const certStateId = channel._id.split('.').pop();
                if (!usedStateIds.has(certStateId)) {
                    try {
                        await this.delObjectAsync(`certificates.${certStateId}.expires`);
                    } catch (e) {
                        this.log.debug(
                            `Could not remove stale state certificates.${certStateId}.expires: ${e.message}`,
                        );
                    }
                    try {
                        await this.delObjectAsync(`certificates.${certStateId}.daysLeft`);
                    } catch (e) {
                        this.log.debug(
                            `Could not remove stale state certificates.${certStateId}.daysLeft: ${e.message}`,
                        );
                    }
                    try {
                        await this.delObjectAsync(`certificates.${certStateId}`);
                    } catch (e) {
                        this.log.debug(`Could not remove stale channel certificates.${certStateId}: ${e.message}`);
                    }
                    this.log.debug(`Removed stale certificate states for "${certStateId}"`);
                }
            }

            let defaultSslOptions = null;
            this.invalidCertHosts.clear();

            // Resolve each collection and create SecureContexts
            for (const collName of usedCollections) {
                const resolved = this.resolveCertCollection(collName, obj);
                if (!resolved) {
                    const affectedHosts = this.markInvalidCertificateHosts(collName);
                    this.log.error(`Certificate collection "${collName}" not found or incomplete`);
                    if (affectedHosts.length > 0) {
                        this.log.error(`HTTPS disabled for host(s): ${affectedHosts.join(', ')}`);
                    }
                    continue;
                }

                this.clearInvalidCertificateHosts(collName);

                // Cache cert content for change detection
                this.certPemCache[collName] = SimpleProxyManager.getCertificateCacheValue(resolved);

                // Create SecureContext for every hostname that uses this collection
                let ctx;
                try {
                    ctx = tls.createSecureContext({
                        key: resolved.key,
                        cert: resolved.cert,
                    });
                } catch (tlsErr) {
                    const affectedHosts = this.markInvalidCertificateHosts(collName);
                    this.log.error(`Failed to create TLS context for "${collName}": ${tlsErr.message}`);
                    if (affectedHosts.length > 0) {
                        this.log.error(`HTTPS disabled for host(s): ${affectedHosts.join(', ')}`);
                    }
                    continue;
                }
                for (const [hostname, backend] of Object.entries(this.backends)) {
                    if (backend.certificate === collName) {
                        this.certContexts[hostname] = ctx;
                    }
                }

                // Default certificate for HTTPS server
                if (collName === defaultCertName) {
                    defaultSslOptions = { key: resolved.key, cert: resolved.cert };
                }

                // Track expiry and create per-certificate states
                const stateId = SimpleProxyManager.getCertificateStateId(collName);
                await this.ensureCertStates(collName);
                const expiryDate = SimpleProxyManager.getExpiryFromPem(resolved.cert);
                if (expiryDate && !isNaN(expiryDate.getTime())) {
                    const daysLeft = Math.floor((expiryDate.getTime() - Date.now()) / (1000 * 60 * 60 * 24));
                    await this.setStateAsync(`certificates.${stateId}.expires`, expiryDate.toISOString(), true);
                    await this.setStateAsync(`certificates.${stateId}.daysLeft`, daysLeft, true);
                    this.log.debug(
                        `Certificate "${collName}": valid until ${expiryDate.toISOString()} (${daysLeft} days)`,
                    );
                    if (this.config.certWarnDays > 0 && daysLeft < this.config.certWarnDays) {
                        this.log.warn(`Certificate "${collName}" expires in ${daysLeft} days!`);
                    }
                } else {
                    await this.setStateAsync(`certificates.${stateId}.expires`, '', true);
                    await this.setStateAsync(`certificates.${stateId}.daysLeft`, 0, true);
                    this.log.debug(`Certificate "${collName}" loaded (expiry date unknown)`);
                }
            }

            if (!defaultSslOptions) {
                this.log.error('Default certificate collection is unavailable – HTTPS server cannot start');
                return null;
            }

            return defaultSslOptions;
        } catch (e) {
            this.log.error(`Error loading certificates: ${e.message}`);
            return null;
        }
    }

    /**
     * Periodically checks all active certificates for content changes and
     * refreshes SNI contexts + expiry states. Called on the certCheckHours
     * interval. Covers the default certificate and all backend-assigned certs.
     */
    async checkCertificateRenewal() {
        try {
            const obj = await this.getForeignObjectAsync('system.certificates');
            if (!obj || !obj.native) {
                return;
            }

            let changed = false;
            let newDefault = null;

            const defaultCertName = 'default';
            const usedCertNames = new Set();

            // Always check default certificate
            usedCertNames.add(defaultCertName);
            for (const backend of Object.values(this.backends)) {
                if (backend.certificate) {
                    usedCertNames.add(backend.certificate);
                }
            }

            for (const collName of usedCertNames) {
                try {
                    const resolved = this.resolveCertCollection(collName, obj);
                    if (!resolved) {
                        const affectedHosts = this.markInvalidCertificateHosts(collName);
                        if (affectedHosts.length > 0) {
                            this.log.warn(
                                `Certificate collection "${collName}" is unavailable – HTTPS disabled for: ${affectedHosts.join(', ')}`,
                            );
                        }
                        continue;
                    }

                    const hostnames = [];
                    for (const [hostname, backend] of Object.entries(this.backends)) {
                        if (backend.certificate === collName) {
                            hostnames.push(hostname);
                        }
                    }

                    // Check whether cert content has changed or a SecureContext is missing after recovery
                    const certChanged =
                        SimpleProxyManager.getCertificateCacheValue(resolved) !== this.certPemCache[collName];
                    const missingContext = hostnames.some(hostname => !this.certContexts[hostname]);

                    if (certChanged || missingContext) {
                        let ctx;
                        try {
                            ctx = tls.createSecureContext({
                                key: resolved.key,
                                cert: resolved.cert,
                            });
                        } catch (tlsErr) {
                            const affectedHosts = this.markInvalidCertificateHosts(collName);
                            this.log.error(`Failed to create TLS context for "${collName}": ${tlsErr.message}`);
                            if (affectedHosts.length > 0) {
                                this.log.error(`HTTPS disabled for host(s): ${affectedHosts.join(', ')}`);
                            }
                            continue;
                        }
                        // Update all hostnames that use this collection
                        for (const hostname of hostnames) {
                            this.certContexts[hostname] = ctx;
                        }
                        if (certChanged) {
                            this.certPemCache[collName] = SimpleProxyManager.getCertificateCacheValue(resolved);
                            changed = true;
                            this.log.info(`Certificate "${collName}" automatically reloaded`);
                        }
                    }

                    const recoveredHosts = this.clearInvalidCertificateHosts(collName);
                    if (recoveredHosts.length > 0) {
                        this.log.info(
                            `Certificate collection "${collName}" restored – HTTPS re-enabled for: ${recoveredHosts.join(', ')}`,
                        );
                    }

                    // Update per-certificate states
                    const stateId = SimpleProxyManager.getCertificateStateId(collName);
                    const expiryDate = SimpleProxyManager.getExpiryFromPem(resolved.cert);
                    if (expiryDate && !isNaN(expiryDate.getTime())) {
                        const daysLeft = Math.floor((expiryDate.getTime() - Date.now()) / (1000 * 60 * 60 * 24));
                        await this.setStateAsync(`certificates.${stateId}.expires`, expiryDate.toISOString(), true);
                        await this.setStateAsync(`certificates.${stateId}.daysLeft`, daysLeft, true);
                        if (this.config.certWarnDays > 0 && daysLeft < this.config.certWarnDays) {
                            this.log.warn(`Certificate "${collName}" expires in ${daysLeft} days!`);
                        }
                    }

                    // Track default cert – needed to update the server's base SecureContext
                    if (collName === defaultCertName) {
                        newDefault = resolved;
                    }
                } catch (e) {
                    this.log.error(`Error while processing certificate "${collName}": ${e.message}`);
                }
            }

            // Update default server context if anything changed
            if (changed && newDefault && this.httpsServer) {
                this.httpsServer.setSecureContext({
                    key: newDefault.key,
                    cert: newDefault.cert,
                });
            }
        } catch (e) {
            this.log.error(`Error checking certificates: ${e.message}`);
        }
    }

    // ============ HOSTNAME VALIDATION ============

    /**
     * Checks whether a hostname is valid according to RFC 1123.
     * Allowed: a-z, A-Z, 0-9, hyphens, dots.
     * No label may start or end with a hyphen.
     * Max. 253 characters total, max. 63 characters per label.
     * No port suffix allowed.
     *
     * @param hostname - The hostname to validate
     */
    static isValidHostname(hostname) {
        if (!hostname || typeof hostname !== 'string') {
            return false;
        }
        if (hostname.includes(':')) {
            return false;
        } // no port allowed
        if (hostname.length > 253) {
            return false;
        }
        const labels = hostname.split('.');
        return labels.every(
            label => label.length > 0 && label.length <= 63 && /^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(label),
        );
    }

    /**
     * Parses a Host header strictly: configured hostname with optional numeric port.
     * Returns the lower-case hostname or null if the header is malformed.
     *
     * @param hostHeader - Raw Host header value
     */
    static parseHostHeader(hostHeader) {
        if (!hostHeader || typeof hostHeader !== 'string') {
            return null;
        }
        const value = hostHeader.trim();
        const match = /^([^:]+)(?::([1-9]\d{0,4}))?$/.exec(value);
        if (!match) {
            return null;
        }
        const hostname = match[1].toLowerCase();
        if (!SimpleProxyManager.isValidHostname(hostname)) {
            return null;
        }
        if (match[2] !== undefined) {
            const port = Number(match[2]);
            if (!Number.isInteger(port) || port < 1 || port > 65535) {
                return null;
            }
        }
        return hostname;
    }

    /**
     * Builds a safe ioBroker state ID segment for a certificate collection name.
     * Simple names remain unchanged; other characters are hex-encoded to avoid
     * nested/invalid object paths.
     *
     * @param collName - Certificate collection name
     */
    static getCertificateStateId(collName) {
        const name = String(collName);
        if (/^[A-Za-z0-9_-]+$/.test(name)) {
            return name;
        }
        return `cert_${Buffer.from(name, 'utf8').toString('hex')}`;
    }

    /**
     * Builds the change-detection cache value for a resolved certificate.
     *
     * @param resolved - Resolved certificate collection
     */
    static getCertificateCacheValue(resolved) {
        return `${resolved.key}\n${resolved.cert}`;
    }

    /**
     * Checks whether a request URL targets a valid ACME HTTP-01 challenge token.
     * Only the exact challenge path with a single token segment is accepted.
     *
     * @param url - Request URL
     */
    static isAcmeChallengePath(url) {
        if (!url || typeof url !== 'string') {
            return false;
        }
        const path = url.split('?')[0].split('#')[0];
        const prefix = '/.well-known/acme-challenge/';
        if (!path.startsWith(prefix)) {
            return false;
        }
        return /^[A-Za-z0-9_-]+$/.test(path.slice(prefix.length));
    }

    // ============ PER-CERTIFICATE STATE OBJECTS ============

    /**
     * Extracts the expiry date from a PEM certificate string.
     * Returns a Date object, or null if parsing fails.
     * Uses Node.js crypto.X509Certificate (available since Node 15).
     *
     * @param certPem - PEM-encoded certificate string
     */
    static getExpiryFromPem(certPem) {
        try {
            const x509 = new crypto.X509Certificate(certPem);
            return new Date(x509.validTo);
        } catch {
            return null;
        }
    }

    /**
     * Marks all hosts that use a missing/incomplete certificate collection.
     * Marked hosts are prevented from HTTPS serving until cert data is valid again.
     *
     * @param collectionName - Certificate collection name
     */
    markInvalidCertificateHosts(collectionName) {
        const newlyMarked = [];
        for (const [hostname, backend] of Object.entries(this.backends)) {
            if (backend.certificate === collectionName) {
                delete this.certContexts[hostname];
                if (!this.invalidCertHosts.has(hostname)) {
                    this.invalidCertHosts.add(hostname);
                    newlyMarked.push(hostname);
                }
            }
        }
        return newlyMarked;
    }

    /**
     * Clears the invalid marker for all hosts using a certificate collection.
     *
     * @param collectionName - Certificate collection name
     */
    clearInvalidCertificateHosts(collectionName) {
        const recoveredHosts = [];
        for (const [hostname, backend] of Object.entries(this.backends)) {
            if (backend.certificate === collectionName && this.invalidCertHosts.has(hostname)) {
                this.invalidCertHosts.delete(hostname);
                recoveredHosts.push(hostname);
            }
        }
        return recoveredHosts;
    }

    /**
     * Checks if a host has a usable HTTPS certificate context.
     *
     * @param hostname - Backend hostname
     */
    hasReadyCertificateForHost(hostname) {
        return !!(hostname && this.certContexts[hostname] && !this.invalidCertHosts.has(hostname));
    }

    /**
     * Returns the configured backend for a hostname, never inherited object properties.
     *
     * @param hostname - Lower-case backend hostname
     */
    getBackend(hostname) {
        if (!hostname || !Object.hasOwn(this.backends, hostname)) {
            return null;
        }
        return this.backends[hostname];
    }

    /**
     * The adapter is considered connected only when both listeners are active.
     */
    updateConnectionState() {
        try {
            this.setState('info.connection', this.httpsListening && this.httpListening, true);
        } catch (e) {
            this.log.debug(`Could not update info.connection state: ${e.message}`);
        }
    }

    /**
     * Removes query strings and fragments from a URL for logging.
     *
     * @param url - Request URL
     */
    static redactUrl(url) {
        if (!url || typeof url !== 'string') {
            return '';
        }
        let end = url.length;
        const queryIndex = url.indexOf('?');
        if (queryIndex !== -1) {
            end = queryIndex;
        }
        const fragmentIndex = url.indexOf('#');
        if (fragmentIndex !== -1 && fragmentIndex < end) {
            end = fragmentIndex;
        }
        return url.slice(0, end);
    }

    /**
     * Logs a non-transient proxy error, throttling repeated identical errors.
     *
     * @param key - Error throttle key (host, target, error type)
     * @param logLine - The log message to emit
     */
    logProxyError(key, logLine) {
        const now = Date.now();
        const state = this.proxyErrorLogLimiter.get(key);
        if (state && now - state.lastLogged < PROXY_ERROR_LOG_INTERVAL_MS) {
            state.suppressed++;
            return;
        }
        let suffix = '';
        if (state && state.suppressed > 0) {
            suffix = ` (${state.suppressed} repeated error(s) suppressed)`;
        }
        this.log.error(`${logLine}${suffix}`);
        this.proxyErrorLogLimiter.set(key, { lastLogged: now, suppressed: 0 });
        if (this.proxyErrorLogLimiter.size > 1000) {
            this.proxyErrorLogLimiter.delete(this.proxyErrorLogLimiter.keys().next().value);
        }
    }

    /**
     * Tracks a WebSocket upgrade socket so it can be destroyed on unload.
     *
     * @param socket - The upgraded network socket
     */
    trackSocket(socket) {
        this.activeSockets.add(socket);
        socket.once('close', () => this.activeSockets.delete(socket));
    }

    /**
     * Builds a robust proxy error text. Some socket errors have an empty
     * message, so we also include code/system fields as fallback.
     *
     * @param err - Error emitted by http-proxy
     */
    static formatProxyError(err) {
        const details = [];
        const message = err && typeof err.message === 'string' ? err.message.trim() : '';

        if (message) {
            details.push(message);
        }

        if (err && typeof err === 'object') {
            if (err.code) {
                details.push(`code=${err.code}`);
            }
            if (err.syscall) {
                details.push(`syscall=${err.syscall}`);
            }
            if (err.address) {
                details.push(`address=${err.address}`);
            }
            if (err.port) {
                details.push(`port=${err.port}`);
            }
        }

        return details.length > 0 ? details.join(', ') : 'unknown error';
    }

    /**
     * Classifies common backend connection interruptions that are expected
     * during backend restarts and should not be treated as hard adapter errors.
     *
     * @param err - Error emitted by http-proxy
     */
    static isTransientBackendError(err) {
        const code = err && err.code;
        return (
            code === 'ECONNREFUSED' ||
            code === 'ECONNRESET' ||
            code === 'EPIPE' ||
            code === 'ETIMEDOUT' ||
            code === 'EHOSTUNREACH' ||
            code === 'ENOTFOUND' ||
            code === 'EAI_AGAIN'
        );
    }

    /**
     * Creates the dynamic state objects for a certificate collection
     * under certificates.<name>.expires and certificates.<name>.daysLeft.
     * Uses setObjectNotExistsAsync so existing objects are not overwritten.
     *
     * @param collName - Name of the certificate collection
     */
    async ensureCertStates(collName) {
        const stateId = SimpleProxyManager.getCertificateStateId(collName);
        await this.setObjectNotExistsAsync(`certificates.${stateId}`, {
            type: 'channel',
            common: { name: `Certificate: ${collName}` },
            native: {},
        });
        await this.setObjectNotExistsAsync(`certificates.${stateId}.expires`, {
            type: 'state',
            common: {
                role: 'date',
                name: 'Expiry date',
                type: 'string',
                read: true,
                write: false,
                def: '',
            },
            native: {},
        });
        await this.setObjectNotExistsAsync(`certificates.${stateId}.daysLeft`, {
            type: 'state',
            common: {
                role: 'value',
                name: 'Days until expiry',
                type: 'number',
                read: true,
                write: false,
                unit: 'days',
                def: 0,
            },
            native: {},
        });
    }

    // ============ IP PARSING (CIDR) ============

    static parseIPv4Octets(ip) {
        if (!ip || typeof ip !== 'string') {
            return null;
        }
        const parts = ip.split('.');
        if (parts.length !== 4) {
            return null;
        }
        const bytes = [];
        for (const part of parts) {
            if (!/^(0|[1-9]\d{0,2})$/.test(part)) {
                return null;
            }
            const value = Number(part);
            if (value > 255) {
                return null;
            }
            bytes.push(value);
        }
        return bytes;
    }

    static parseIPv4(ip) {
        const bytes = SimpleProxyManager.parseIPv4Octets(ip);
        if (!bytes) {
            return null;
        }
        // Return as 16-byte IPv6-mapped IPv4 address (::ffff:x.x.x.x)
        // so all IP comparisons can be done uniformly in 128-bit space.
        return [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, bytes[0], bytes[1], bytes[2], bytes[3]];
    }

    static parseIPv6(ip) {
        if (!ip || typeof ip !== 'string') {
            return null;
        }
        if (ip.includes('%')) {
            return null;
        }
        let address = ip;
        if (address.includes('.')) {
            const lastColon = address.lastIndexOf(':');
            if (lastColon === -1) {
                return null;
            }
            const octets = SimpleProxyManager.parseIPv4Octets(address.slice(lastColon + 1));
            if (!octets) {
                return null;
            }
            const high = ((octets[0] << 8) | octets[1]).toString(16);
            const low = ((octets[2] << 8) | octets[3]).toString(16);
            address = `${address.slice(0, lastColon + 1)}${high}:${low}`;
        }
        const halves = address.split('::');
        if (halves.length > 2) {
            return null;
        }
        let groups;
        if (halves.length === 2) {
            const left = halves[0] ? halves[0].split(':') : [];
            const right = halves[1] ? halves[1].split(':') : [];
            const missing = 8 - left.length - right.length;
            if (missing < 1) {
                return null;
            }
            groups = [...left, ...Array(missing).fill('0'), ...right];
        } else {
            groups = address.split(':');
        }
        if (groups.length !== 8) {
            return null;
        }
        const bytes = [];
        for (const group of groups) {
            if (!/^[0-9a-fA-F]{1,4}$/.test(group)) {
                return null;
            }
            const value = parseInt(group, 16);
            bytes.push((value >> 8) & 0xff, value & 0xff);
        }
        return bytes;
    }

    static parseIP(ip) {
        if (!ip || typeof ip !== 'string') {
            return null;
        }
        ip = ip.trim();
        if (!ip) {
            return null;
        }
        if (ip.includes(':')) {
            return SimpleProxyManager.parseIPv6(ip);
        }
        return SimpleProxyManager.parseIPv4(ip);
    }

    static parseCIDR(cidr) {
        if (!cidr || typeof cidr !== 'string') {
            return null;
        }
        cidr = cidr.trim();
        const parts = cidr.split('/');
        if (parts.length < 1 || parts.length > 2) {
            return null;
        }
        const ipStr = parts[0];
        if (!ipStr) {
            return null;
        }
        const isIPv6 = ipStr.includes(':');
        const bytes = SimpleProxyManager.parseIP(ipStr);
        if (!bytes) {
            return null;
        }
        let prefixLen;
        if (parts.length === 2) {
            const prefixStr = parts[1];
            if (!/^(0|[1-9]\d{0,2})$/.test(prefixStr)) {
                return null;
            }
            prefixLen = Number(prefixStr);
        } else {
            prefixLen = isIPv6 ? 128 : 32;
        }
        const isIPv4Mapped = bytes.slice(0, 10).every(b => b === 0) && bytes[10] === 0xff && bytes[11] === 0xff;
        if (isIPv6) {
            if (isIPv4Mapped) {
                if (prefixLen <= 32) {
                    prefixLen += 96;
                } else if (prefixLen < 96) {
                    return null;
                }
            }
            if (prefixLen < 0 || prefixLen > 128) {
                return null;
            }
        } else {
            if (prefixLen < 0 || prefixLen > 32) {
                return null;
            }
            // IPv4 prefixes are shifted by 96 bits (128 − 32) to match
            // the IPv6-mapped IPv4 representation used internally.
            prefixLen += 96;
        }
        return { bytes, prefixLen };
    }

    static ipMatchesCIDR(ipBytes, network) {
        for (let i = 0; i < 16; i++) {
            const bits = Math.min(8, Math.max(0, network.prefixLen - i * 8));
            if (bits === 0) {
                break;
            }
            const mask = (0xff << (8 - bits)) & 0xff;
            if ((ipBytes[i] & mask) !== (network.bytes[i] & mask)) {
                return false;
            }
        }
        return true;
    }

    // ============ IP FILTERING ============

    /**
     * Determines the real client IP from the socket.
     * X-Forwarded-For is NOT trusted (spoofing protection).
     * The proxy uses xfwd:true and adds the header correctly for backends.
     *
     * @param req - The incoming HTTP request
     */
    getClientIP(req) {
        const ip = req.socket.remoteAddress;
        // Convert IPv6-mapped IPv4 addresses (::ffff:192.168.0.1 -> 192.168.0.1)
        if (ip && ip.startsWith('::ffff:') && ip.includes('.')) {
            return ip.substring(7);
        }
        return ip;
    }

    /**
     * Checks whether a client IP is allowed to access a backend.
     * Returns true if no networks are configured (open access), or if the
     * IP matches one of the configured CIDR ranges.
     *
     * @param clientIP - The client's IP address
     * @param backend - The backend configuration object
     */
    isAllowedIP(clientIP, backend) {
        if (!clientIP) {
            return false;
        }

        const networks = backend.parsedNetworks;
        // No networks configured = all IPs allowed
        if (!networks || networks.length === 0) {
            return true;
        }

        const ipBytes = SimpleProxyManager.parseIP(clientIP);
        if (!ipBytes) {
            return false;
        }

        for (const network of networks) {
            if (SimpleProxyManager.ipMatchesCIDR(ipBytes, network)) {
                return true;
            }
        }
        return false;
    }

    // ============ REQUEST HANDLERS ============

    /**
     * Removes incoming forwarding headers (X-Forwarded-*, Forwarded, X-Real-IP, ...)
     * to prevent spoofing. http-proxy (xfwd:true) then re-adds X-Forwarded-For/Proto/Host/Port
     * with correct values derived from the socket.
     *
     * @param req - The incoming HTTP request
     */
    stripForwardedHeaders(req) {
        for (const header of Object.keys(req.headers)) {
            if (
                header.startsWith('x-forwarded-') ||
                header === 'forwarded' ||
                header === 'x-real-ip' ||
                header === 'x-original-url' ||
                header === 'x-rewrite-url'
            ) {
                delete req.headers[header];
            }
        }
    }

    /**
     * HTTPS request handler: serves only backends that have a certificate.
     * Backends without a certificate receive an HTTP redirect.
     *
     * @param req - The incoming HTTPS request
     * @param res - The HTTP response object
     */
    handleRequest(req, res) {
        try {
            this.stripForwardedHeaders(req);
            const host = SimpleProxyManager.parseHostHeader(req.headers.host);
            if (!host) {
                const headers = { 'Content-Type': 'text/html; charset=utf-8' };
                if (this.hstsHeader) {
                    headers['Strict-Transport-Security'] = this.hstsHeader;
                }
                res.writeHead(400, headers);
                res.end('<h1>400 Bad Request</h1>');
                return;
            }
            const clientIP = this.getClientIP(req);
            const backend = this.getBackend(host);

            if (this.config.logRequests) {
                this.log.debug(`${clientIP} -> HTTPS ${host}${SimpleProxyManager.redactUrl(req.url)}`);
            }

            // Unknown host (should not happen – SNICallback rejects unknown hosts)
            if (!backend) {
                const headers = { 'Content-Type': 'text/html; charset=utf-8' };
                if (this.hstsHeader) {
                    headers['Strict-Transport-Security'] = this.hstsHeader;
                }
                res.writeHead(421, headers);
                res.end('<h1>421 Misdirected Request</h1>');
                return;
            }

            // IP filtering
            if (!this.isAllowedIP(clientIP, backend)) {
                if (this.config.logSecurity) {
                    this.log.warn(`Access denied for ${clientIP} on ${host}`);
                }
                const headers = { 'Content-Type': 'text/html; charset=utf-8' };
                if (this.hstsHeader) {
                    headers['Strict-Transport-Security'] = this.hstsHeader;
                }
                res.writeHead(403, headers);
                res.end('<h1>403 Forbidden</h1>');
                return;
            }

            // Backend without certificate → only reachable via HTTP
            if (!backend.certificate) {
                const httpPort = this.config.httpPort || 80;
                const portSuffix = httpPort === 80 ? '' : `:${httpPort}`;
                res.writeHead(302, {
                    Location: `http://${host}${portSuffix}${req.url}`,
                });
                res.end();
                return;
            }

            // Host requires HTTPS certificate, but no valid context is available.
            if (!this.hasReadyCertificateForHost(host)) {
                const headers = { 'Content-Type': 'text/html; charset=utf-8' };
                if (this.hstsHeader) {
                    headers['Strict-Transport-Security'] = this.hstsHeader;
                }
                res.writeHead(503, headers);
                res.end('<h1>503 Service Unavailable</h1>');
                return;
            }

            // HSTS only for HTTPS backends
            if (this.hstsHeader) {
                res.setHeader('Strict-Transport-Security', this.hstsHeader);
            }

            // Forward request to backend
            this.proxy.web(req, res, {
                target: backend.target,
                changeOrigin: backend.changeOrigin,
            });
        } catch (e) {
            const message = e && e.message ? e.message : String(e);
            this.log.error(`HTTPS request handling failed: ${message}`);
            if (res && typeof res.writeHead === 'function' && !res.headersSent) {
                const headers = { 'Content-Type': 'text/html; charset=utf-8' };
                if (this.hstsHeader) {
                    headers['Strict-Transport-Security'] = this.hstsHeader;
                }
                res.writeHead(500, headers);
                res.end('<h1>500 Internal Server Error</h1>');
            } else if (res && typeof res.destroy === 'function') {
                res.destroy();
            }
        }
    }

    /**
     * HTTP request handler: serves backends without a certificate directly.
     * Backends with a certificate are redirected to HTTPS.
     * ACME challenges are always forwarded.
     *
     * @param req - The incoming HTTP request
     * @param res - The HTTP response object
     */
    handleHttpRequest(req, res) {
        try {
            this.stripForwardedHeaders(req);
            const host = SimpleProxyManager.parseHostHeader(req.headers.host);
            if (!host) {
                res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
                res.end('<h1>400 Bad Request</h1>');
                return;
            }

            // Forward ACME challenge (only when acmePort is configured)
            if (this.config.acmePort && SimpleProxyManager.isAcmeChallengePath(req.url)) {
                this.proxy.web(req, res, {
                    target: `http://127.0.0.1:${this.config.acmePort}`,
                });
                return;
            }

            const clientIP = this.getClientIP(req);
            const backend = this.getBackend(host);

            if (this.config.logRequests) {
                this.log.debug(`${clientIP} -> HTTP ${host}${SimpleProxyManager.redactUrl(req.url)}`);
            }

            // Unknown host
            if (!backend) {
                this.log.debug(`Unknown host (HTTP): ${host}`);
                res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
                res.end('<h1>404 Not Found</h1>');
                return;
            }

            // IP filtering
            if (!this.isAllowedIP(clientIP, backend)) {
                if (this.config.logSecurity) {
                    this.log.warn(`Access denied for ${clientIP} on ${host} (HTTP)`);
                }
                res.writeHead(403, { 'Content-Type': 'text/html; charset=utf-8' });
                res.end('<h1>403 Forbidden</h1>');
                return;
            }

            // Backend with certificate → redirect to HTTPS
            if (backend.certificate) {
                const httpsPort = this.config.httpsPort || 443;
                const portSuffix = httpsPort === 443 ? '' : `:${httpsPort}`;
                res.writeHead(301, {
                    Location: `https://${host}${portSuffix}${req.url}`,
                });
                res.end();
                return;
            }

            // Forward request to backend (HTTP)
            this.proxy.web(req, res, {
                target: backend.target,
                changeOrigin: backend.changeOrigin,
            });
        } catch (e) {
            const message = e && e.message ? e.message : String(e);
            this.log.error(`HTTP request handling failed: ${message}`);
            if (res && typeof res.writeHead === 'function' && !res.headersSent) {
                res.writeHead(500, { 'Content-Type': 'text/html; charset=utf-8' });
                res.end('<h1>500 Internal Server Error</h1>');
            } else if (res && typeof res.destroy === 'function') {
                res.destroy();
            }
        }
    }

    /**
     * WebSocket upgrade handler for both HTTPS (WSS) and HTTP (WS).
     * Enforces IP filtering and protocol/certificate consistency:
     * WSS upgrades are only forwarded for backends with a certificate,
     * WS upgrades only for backends without.
     *
     * @param req - The incoming upgrade request
     * @param socket - The network socket between server and client
     * @param head - The first packet of the upgraded stream
     */
    handleUpgrade(req, socket, head) {
        try {
            this.stripForwardedHeaders(req);
            const host = SimpleProxyManager.parseHostHeader(req.headers.host);
            if (!host) {
                socket.destroy();
                return;
            }
            const clientIP = this.getClientIP(req);
            const backend = this.getBackend(host);
            const isHttps = req.socket.encrypted;

            if (this.config.logRequests) {
                this.log.debug(
                    `${clientIP} -> WS${isHttps ? 'S' : ''} ${host}${SimpleProxyManager.redactUrl(req.url)}`,
                );
            }

            if (!backend) {
                socket.destroy();
                return;
            }

            // HTTPS upgrade only for backends with certificate, HTTP upgrade only for those without
            if (isHttps && !backend.certificate) {
                socket.destroy();
                return;
            }
            if (!isHttps && backend.certificate) {
                socket.destroy();
                return;
            }

            if (isHttps && backend.certificate && !this.hasReadyCertificateForHost(host)) {
                socket.destroy();
                return;
            }

            // IP filtering for WebSockets as well
            if (!this.isAllowedIP(clientIP, backend)) {
                if (this.config.logSecurity) {
                    this.log.warn(`WebSocket access denied for ${clientIP}`);
                }
                socket.destroy();
                return;
            }

            this.proxy.ws(req, socket, head, {
                target: backend.target,
                changeOrigin: backend.changeOrigin,
            });
        } catch (e) {
            const message = e && e.message ? e.message : String(e);
            this.log.error(`WebSocket upgrade handling failed: ${message}`);
            if (socket && typeof socket.destroy === 'function') {
                socket.destroy();
            }
        }
    }

    // ============ PROXY STARTUP ============

    startProxy(sslOptions) {
        const config = this.config;
        this.httpsListening = false;
        this.httpListening = false;

        // Create proxy server
        this.proxy = httpProxy.createProxyServer({
            xfwd: true, // add X-Forwarded-* headers
            ws: true, // WebSocket support
            proxyTimeout: 30000, // 30s backend timeout
            timeout: 30000, // 30s socket timeout
        });

        // Error handling for proxy (res can be a socket during WebSocket upgrades)
        this.proxy.on('error', (err, req, res) => {
            try {
                const hostHeader = req && req.headers ? req.headers.host : '';
                const host = SimpleProxyManager.parseHostHeader(hostHeader) || '';
                const backend = host ? this.getBackend(host) : null;
                const target = (backend && backend.target) || 'unknown target';
                const method = (req && req.method) || '?';
                const url = SimpleProxyManager.redactUrl(req && req.url);
                const errorText = SimpleProxyManager.formatProxyError(err);
                const logLine = `Proxy error: ${method} ${host || 'unknown-host'}${url} -> ${target} (${errorText})`;

                if (SimpleProxyManager.isTransientBackendError(err)) {
                    // Expected during backend restarts: keep default logs quiet.
                    this.log.debug(logLine);
                } else {
                    this.logProxyError(`${host || 'unknown-host'}|${target}|${errorText}`, logLine);
                }

                if (res && typeof res.writeHead === 'function' && !res.headersSent) {
                    const headers = { 'Content-Type': 'text/html; charset=utf-8' };
                    if (this.hstsHeader) {
                        headers['Strict-Transport-Security'] = this.hstsHeader;
                    }
                    res.writeHead(502, headers);
                    res.end('<h1>502 Bad Gateway</h1>');
                } else if (res && typeof res.destroy === 'function') {
                    // WebSocket upgrade: res is a net.Socket
                    res.destroy();
                }
            } catch (handlerError) {
                const message = handlerError && handlerError.message ? handlerError.message : String(handlerError);
                this.log.error(`Proxy error handler failed: ${message}`);
                if (res && typeof res.destroy === 'function') {
                    res.destroy();
                }
            }
        });

        // HSTS header for all proxy responses (HTTPS only)
        if (this.hstsHeader) {
            this.proxy.on('proxyRes', (proxyRes, req) => {
                try {
                    // Only set HSTS for encrypted connections
                    if (req && req.socket && req.socket.encrypted && proxyRes && proxyRes.headers) {
                        proxyRes.headers['strict-transport-security'] = this.hstsHeader;
                    }
                } catch (e) {
                    const message = e && e.message ? e.message : String(e);
                    this.log.error(`Proxy response handling failed: ${message}`);
                }
            });
        }

        // ---- HTTPS server (always on, default certificate is mandatory) ----
        this.httpsServer = https.createServer(
            {
                ...sslOptions,
                minVersion: 'TLSv1.2',
                SNICallback: (servername, cb) => {
                    const name = (servername || '').toLowerCase();
                    const ctx = this.certContexts[name];
                    const backend = this.getBackend(name);
                    if (ctx) {
                        // Known host with its own certificate
                        cb(null, ctx);
                    } else if (backend && !backend.certificate) {
                        // Backend without own certificate → default context for HTTP redirect
                        cb(null, null);
                    } else if (backend && backend.certificate) {
                        // Host is configured for HTTPS but the certificate is unavailable.
                        cb(new Error('Configured certificate unavailable'));
                    } else {
                        // Unknown hostname → reject TLS handshake
                        this.log.debug(`TLS handshake rejected for unknown host: ${servername}`);
                        cb(new Error('Unknown hostname'));
                    }
                },
            },
            (req, res) => {
                this.handleRequest(req, res);
            },
        );

        this.httpsServer.on('upgrade', (req, socket, head) => {
            this.trackSocket(socket);
            this.handleUpgrade(req, socket, head);
        });

        const httpsPort = config.httpsPort ?? 443;

        this.httpsServer.on('error', err => {
            this.log.error(`HTTPS server error: ${err.message}`);
            if (err.code === 'EADDRINUSE') {
                this.log.error(`Port ${httpsPort} is already in use!`);
            } else if (err.code === 'EACCES') {
                this.log.error(`No permission for port ${httpsPort} – elevated privileges required for ports < 1024`);
            }
            this.httpsListening = false;
            this.updateConnectionState();
        });

        this.httpsServer.on('close', () => {
            this.httpsListening = false;
            this.updateConnectionState();
        });

        this.httpsServer.listen(httpsPort, '::', () => {
            if (this.stopping) {
                return;
            }
            this.log.info(`HTTPS reverse proxy running on port ${httpsPort} (IPv4 + IPv6)`);
            this.httpsListening = true;
            this.updateConnectionState();
            void registerUsedResource(this, 'tcpPort', { port: httpsPort });
        });

        // ---- HTTP server (always on) ----
        const httpPort = config.httpPort ?? 80;
        this.httpServer = http.createServer((req, res) => {
            this.handleHttpRequest(req, res);
        });

        this.httpServer.on('upgrade', (req, socket, head) => {
            this.trackSocket(socket);
            this.handleUpgrade(req, socket, head);
        });

        this.httpServer.on('error', err => {
            this.log.error(`HTTP server error: ${err.message}`);
            if (err.code === 'EADDRINUSE') {
                this.log.error(`Port ${httpPort} is already in use!`);
            } else if (err.code === 'EACCES') {
                this.log.error(`No permission for port ${httpPort} – elevated privileges required for ports < 1024`);
            }
            this.httpListening = false;
            this.updateConnectionState();
        });

        this.httpServer.on('close', () => {
            this.httpListening = false;
            this.updateConnectionState();
        });

        this.httpServer.listen(httpPort, '::', () => {
            if (this.stopping) {
                return;
            }
            this.log.info(`HTTP server running on port ${httpPort} (IPv4 + IPv6)`);
            this.httpListening = true;
            this.updateConnectionState();
            void registerUsedResource(this, 'tcpPort', { port: httpPort });
        });

        // Log backend overview
        this.log.debug('Configured backends:');
        for (const [host, cfg] of Object.entries(this.backends)) {
            const proto = cfg.certificate ? 'HTTPS' : 'HTTP';
            const certInfo = cfg.certificate ? ` [cert: ${cfg.certificate}]` : '';
            const netInfo =
                cfg.allowedNetworks.length > 0 ? ` (networks: ${cfg.allowedNetworks.join(', ')})` : ' (all IPs)';
            this.log.debug(`  ${host} -> ${cfg.target} [${proto}]${certInfo}${netInfo}`);
        }

        // Certificate auto-reload
        let checkIntervalMs = Math.max(1, config.certCheckHours ?? 1) * 3600000;
        if (checkIntervalMs > 2147483647) {
            checkIntervalMs = 2147483647;
            this.log.warn('Certificate check interval too large – limiting to 24.8 days');
        }
        this.certCheckInterval = this.setInterval(() => {
            this.checkCertificateRenewal();
        }, checkIntervalMs);

        this.log.debug(`Certificate check interval: every ${config.certCheckHours ?? 1} hour(s)`);
    }

    // ============ MESSAGE HANDLER (Admin UI) ============

    /**
     * Called by the admin UI (selectSendTo).
     * Returns available certificate collections from system.certificates.
     *
     * @param obj - The message object from the admin UI
     */
    async onMessage(obj) {
        if (!obj || !obj.command) {
            return;
        }

        if (obj.command === 'getCertificateCollections') {
            try {
                const certsObj = await this.getForeignObjectAsync('system.certificates');
                const result = [{ value: '', label: '(no certificate)' }];

                if (certsObj && certsObj.native) {
                    const certs = certsObj.native.certificates || {};

                    // Named certificates: {name}Private / {name}Public / {name}Chained
                    // Also includes the ioBroker default certificate (base name: "default")
                    const certBases = new Set();
                    for (const key of Object.keys(certs)) {
                        if (key.endsWith('Private')) {
                            const base = key.slice(0, -'Private'.length);
                            if (certs[`${base}Public`] || certs[`${base}Chained`]) {
                                certBases.add(base);
                            }
                        }
                    }
                    for (const base of [...certBases].sort()) {
                        result.push({ value: base, label: base });
                    }

                    // Collections (ACME, manual, etc.)
                    const collections = Object.keys(certsObj.native.collections || {});
                    for (const name of collections) {
                        result.push({ value: name, label: name });
                    }
                }

                if (obj.callback) {
                    this.sendTo(obj.from, obj.command, result, obj.callback);
                }
            } catch (e) {
                this.log.error(`Error fetching certificate collections: ${e.message}`);
                if (obj.callback) {
                    this.sendTo(obj.from, obj.command, [], obj.callback);
                }
            }
        }
    }

    // ============ ADAPTER STOP ============

    onUnload(callback) {
        this.stopping = true;
        try {
            this.log.info('Reverse proxy stopping...');

            if (this.certCheckInterval) {
                this.clearInterval(this.certCheckInterval);
                this.certCheckInterval = null;
            }

            if (this.httpsServer) {
                this.httpsServer.close();
                if (typeof this.httpsServer.closeAllConnections === 'function') {
                    this.httpsServer.closeAllConnections();
                }
                this.httpsServer = null;
            }

            if (this.httpServer) {
                this.httpServer.close();
                if (typeof this.httpServer.closeAllConnections === 'function') {
                    this.httpServer.closeAllConnections();
                }
                this.httpServer = null;
            }

            for (const socket of this.activeSockets) {
                if (!socket.destroyed) {
                    socket.destroy();
                }
            }
            this.activeSockets.clear();
            this.proxyErrorLogLimiter.clear();

            if (this.proxy) {
                this.proxy.close();
                this.proxy = null;
            }

            this.httpsListening = false;
            this.httpListening = false;
            this.updateConnectionState();
        } catch (e) {
            this.log.debug(`Error while stopping reverse proxy: ${e.message}`);
        }
        callback();
    }
}

// Adapter export
if (require.main !== module) {
    module.exports = options => new SimpleProxyManager(options);
} else {
    (() => new SimpleProxyManager())();
}
