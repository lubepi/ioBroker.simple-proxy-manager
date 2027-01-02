/* global describe, it */

const assert = require('node:assert/strict');

const adapterCorePath = require.resolve('@iobroker/adapter-core');
require.cache[adapterCorePath] = {
    id: adapterCorePath,
    filename: adapterCorePath,
    loaded: true,
    exports: { Adapter: class {} },
};

const { SimpleProxyManager } = require('../../main');

describe('SimpleProxyManager IP/CIDR parsing', () => {
    describe('parseIPv4', () => {
        it('parses a valid IPv4 address into IPv6-mapped bytes', () => {
            assert.deepEqual(
                SimpleProxyManager.parseIPv4('192.168.1.2'),
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 2],
            );
            assert.deepEqual(
                SimpleProxyManager.parseIPv4('0.0.0.0'),
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0],
            );
            assert.deepEqual(
                SimpleProxyManager.parseIPv4('255.255.255.255'),
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            );
        });

        it('rejects malformed IPv4 addresses', () => {
            const invalid = [
                '',
                '192.168..1',
                '256.0.0.1',
                '01.2.3.4',
                '0x7f.0.0.1',
                '1.2.3',
                '1.2.3.4.5',
                '1.2.3.-1',
                '1.2.3.4a',
                null,
                42,
            ];
            for (const value of invalid) {
                assert.equal(
                    SimpleProxyManager.parseIPv4(value),
                    null,
                    `expected ${JSON.stringify(value)} to be rejected`,
                );
            }
        });
    });

    describe('parseIPv6', () => {
        it('parses compressed, full and uppercase IPv6 addresses', () => {
            assert.deepEqual(SimpleProxyManager.parseIPv6('::1'), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            assert.deepEqual(SimpleProxyManager.parseIPv6('::'), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            assert.deepEqual(
                SimpleProxyManager.parseIPv6('2001:db8::1'),
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            );
            assert.deepEqual(
                SimpleProxyManager.parseIPv6('FE80::1'),
                [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            );
            assert.deepEqual(
                SimpleProxyManager.parseIPv6('2001:db8:0:0:0:0:2:1'),
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1],
            );
        });

        it('parses IPv4-embedded addresses as IPv6-mapped bytes', () => {
            assert.deepEqual(
                SimpleProxyManager.parseIPv6('::ffff:192.168.0.1'),
                SimpleProxyManager.parseIPv4('192.168.0.1'),
            );
        });

        it('rejects malformed IPv6 addresses', () => {
            const invalid = [
                '',
                '1g::1',
                'fe80::1%eth0',
                ':::',
                '1::2::3',
                '1:2:3:4:5:6:7:8::',
                '1:2:3:4:5:6:7',
                '12345::',
                'gggg::',
                '::ffff:192.168.0.999',
                '::ffff:192.168.0.1:80',
                null,
            ];
            for (const value of invalid) {
                assert.equal(
                    SimpleProxyManager.parseIPv6(value),
                    null,
                    `expected ${JSON.stringify(value)} to be rejected`,
                );
            }
        });
    });

    describe('parseIP', () => {
        it('trims input and rejects non-strings', () => {
            assert.deepEqual(SimpleProxyManager.parseIP('  127.0.0.1  '), SimpleProxyManager.parseIPv4('127.0.0.1'));
            assert.deepEqual(SimpleProxyManager.parseIP(' ::1 '), SimpleProxyManager.parseIPv6('::1'));
            assert.equal(SimpleProxyManager.parseIP(''), null);
            assert.equal(SimpleProxyManager.parseIP(null), null);
            assert.equal(SimpleProxyManager.parseIP(123), null);
        });
    });

    describe('parseCIDR', () => {
        it('parses IPv4 CIDRs and defaults to a single-host prefix', () => {
            assert.equal(SimpleProxyManager.parseCIDR('192.168.0.0/24').prefixLen, 120);
            assert.equal(SimpleProxyManager.parseCIDR('10.0.0.0/0').prefixLen, 96);
            assert.equal(SimpleProxyManager.parseCIDR('10.0.0.1').prefixLen, 128);
            assert.equal(SimpleProxyManager.parseCIDR('10.0.0.1/32').prefixLen, 128);
        });

        it('normalizes IPv4-mapped IPv6 CIDR prefixes', () => {
            assert.equal(SimpleProxyManager.parseCIDR('::ffff:192.168.0.0/24').prefixLen, 120);
            assert.equal(SimpleProxyManager.parseCIDR('::ffff:192.168.0.0/120').prefixLen, 120);
            assert.equal(SimpleProxyManager.parseCIDR('::ffff:192.168.0.0/32').prefixLen, 128);
            assert.equal(SimpleProxyManager.parseCIDR('::ffff:192.168.0.0/96').prefixLen, 96);
            assert.equal(SimpleProxyManager.parseCIDR('::ffff:c0a8:0/24').prefixLen, 120);
            assert.equal(SimpleProxyManager.parseCIDR('::ffff:192.168.0.0/33'), null);
            assert.equal(SimpleProxyManager.parseCIDR('::ffff:192.168.0.0/95'), null);
        });

        it('parses native IPv6 CIDRs', () => {
            assert.equal(SimpleProxyManager.parseCIDR('2001:db8::/32').prefixLen, 32);
            assert.equal(SimpleProxyManager.parseCIDR('::/0').prefixLen, 0);
            assert.equal(SimpleProxyManager.parseCIDR('::1/128').prefixLen, 128);
            assert.equal(SimpleProxyManager.parseCIDR('::1').prefixLen, 128);
        });

        it('rejects invalid CIDR values', () => {
            const invalid = [
                '',
                '192.168.0.0/',
                '192.168.0.0/33',
                '192.168.0.0/24/1',
                '192.168.0.0/024',
                '192.168..0/24',
                '2001:db8::/129',
                '2001:db8::/abc',
                null,
                42,
            ];
            for (const value of invalid) {
                assert.equal(
                    SimpleProxyManager.parseCIDR(value),
                    null,
                    `expected ${JSON.stringify(value)} to be rejected`,
                );
            }
        });
    });

    describe('ipMatchesCIDR', () => {
        it('matches IPv4, IPv6 and IPv4-mapped networks', () => {
            const ipv4Network = SimpleProxyManager.parseCIDR('192.168.0.0/24');
            assert.equal(
                SimpleProxyManager.ipMatchesCIDR(SimpleProxyManager.parseIPv4('192.168.0.42'), ipv4Network),
                true,
            );
            assert.equal(
                SimpleProxyManager.ipMatchesCIDR(SimpleProxyManager.parseIPv4('192.168.1.42'), ipv4Network),
                false,
            );

            const mappedNetwork = SimpleProxyManager.parseCIDR('::ffff:192.168.0.0/24');
            assert.equal(
                SimpleProxyManager.ipMatchesCIDR(SimpleProxyManager.parseIPv4('192.168.0.5'), mappedNetwork),
                true,
            );
            assert.equal(
                SimpleProxyManager.ipMatchesCIDR(SimpleProxyManager.parseIPv4('10.0.0.1'), mappedNetwork),
                false,
            );

            const singleHost = SimpleProxyManager.parseCIDR('10.0.0.1/32');
            assert.equal(SimpleProxyManager.ipMatchesCIDR(SimpleProxyManager.parseIPv4('10.0.0.1'), singleHost), true);
            assert.equal(SimpleProxyManager.ipMatchesCIDR(SimpleProxyManager.parseIPv4('10.0.0.2'), singleHost), false);

            const ipv6Network = SimpleProxyManager.parseCIDR('2001:db8::/32');
            assert.equal(
                SimpleProxyManager.ipMatchesCIDR(SimpleProxyManager.parseIPv6('2001:db8::1234'), ipv6Network),
                true,
            );
            assert.equal(
                SimpleProxyManager.ipMatchesCIDR(SimpleProxyManager.parseIPv6('2001:db9::1'), ipv6Network),
                false,
            );

            const allNetwork = SimpleProxyManager.parseCIDR('::/0');
            assert.equal(
                SimpleProxyManager.ipMatchesCIDR(SimpleProxyManager.parseIPv6('2001:db8::1'), allNetwork),
                true,
            );
        });
    });

    describe('isAllowedIP', () => {
        it('allows all IPs for empty networks and enforces configured networks without a localhost bypass', () => {
            const isAllowedIP = SimpleProxyManager.prototype.isAllowedIP;
            assert.equal(isAllowedIP.call({}, '127.0.0.1', { parsedNetworks: [] }), true);

            const backend = { parsedNetworks: [SimpleProxyManager.parseCIDR('10.0.0.0/8')] };
            assert.equal(isAllowedIP.call({}, '10.1.2.3', backend), true);
            assert.equal(isAllowedIP.call({}, '127.0.0.1', backend), false);
            assert.equal(isAllowedIP.call({}, '::1', backend), false);
            assert.equal(isAllowedIP.call({}, null, backend), false);
            assert.equal(isAllowedIP.call({}, 'not-an-ip', backend), false);
        });
    });
});
