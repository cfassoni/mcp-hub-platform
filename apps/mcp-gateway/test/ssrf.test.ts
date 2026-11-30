import { describe, expect, it } from 'vitest';
import { CimdValidationError } from '../src/oauth/cimd.js';
import { assertPublicHttpsUrl, isBlockedHostname, isPublicUnicastIp } from '../src/oauth/ssrf.js';

describe('Anti-SSRF IPv4/IPv6 classifier & URL guard (apps/mcp-gateway/src/oauth/ssrf.ts)', () => {
  describe('isPublicUnicastIp — IPv4 validation & all 15 blocked CIDRs', () => {
    it.each([
      ['0.0.0.0/8 start', '0.0.0.0'],
      ['0.0.0.0/8 end', '0.255.255.255'],
      ['10.0.0.0/8 start', '10.0.0.0'],
      ['10.0.0.0/8 mid', '10.12.34.56'],
      ['10.0.0.0/8 end', '10.255.255.255'],
      ['100.64.0.0/10 start', '100.64.0.0'],
      ['100.64.0.0/10 mid', '100.64.0.1'],
      ['100.64.0.0/10 end', '100.127.255.255'],
      ['127.0.0.0/8 start', '127.0.0.0'],
      ['127.0.0.0/8 loopback', '127.0.0.1'],
      ['127.0.0.0/8 end', '127.255.255.255'],
      ['169.254.0.0/16 start', '169.254.0.0'],
      ['169.254.0.0/16 cloud metadata', '169.254.169.254'],
      ['169.254.0.0/16 end', '169.254.255.255'],
      ['172.16.0.0/12 start', '172.16.0.0'],
      ['172.16.0.0/12 mid', '172.16.0.1'],
      ['172.16.0.0/12 end', '172.31.255.255'],
      ['192.0.0.0/24 start', '192.0.0.0'],
      ['192.0.0.0/24 end', '192.0.0.255'],
      ['192.0.2.0/24 TEST-NET-1 start', '192.0.2.0'],
      ['192.0.2.0/24 TEST-NET-1 end', '192.0.2.255'],
      ['192.88.99.0/24 6to4 anycast start', '192.88.99.0'],
      ['192.88.99.0/24 6to4 anycast end', '192.88.99.255'],
      ['192.168.0.0/16 start', '192.168.0.0'],
      ['192.168.0.0/16 mid', '192.168.1.1'],
      ['192.168.0.0/16 end', '192.168.255.255'],
      ['198.18.0.0/15 start', '198.18.0.0'],
      ['198.18.0.0/15 end', '198.19.255.255'],
      ['198.51.100.0/24 TEST-NET-2 start', '198.51.100.0'],
      ['198.51.100.0/24 TEST-NET-2 end', '198.51.100.255'],
      ['203.0.113.0/24 TEST-NET-3 start', '203.0.113.0'],
      ['203.0.113.0/24 TEST-NET-3 end', '203.0.113.255'],
      ['224.0.0.0/4 multicast start', '224.0.0.0'],
      ['224.0.0.0/4 multicast end', '239.255.255.255'],
      ['240.0.0.0/4 reserved start', '240.0.0.0'],
      ['240.0.0.0/4 broadcast', '255.255.255.255'],
    ])('rejects blocked IPv4 address (%s: %s)', (_label, ip) => {
      expect(isPublicUnicastIp(ip)).toBe(false);
    });

    it.each([
      ['Cloudflare DNS', '1.1.1.1'],
      ['IANA example.com', '93.184.216.34'],
      ['just above 0.0.0.0/8', '1.0.0.0'],
      ['just below 10.0.0.0/8', '9.255.255.255'],
      ['just above 10.0.0.0/8', '11.0.0.0'],
      ['just below 100.64.0.0/10', '100.63.255.255'],
      ['just above 100.64.0.0/10', '100.128.0.1'],
      ['just below 127.0.0.0/8', '126.255.255.255'],
      ['just above 127.0.0.0/8', '128.0.0.1'],
      ['just below 169.254.0.0/16', '169.253.255.255'],
      ['just above 169.254.0.0/16', '169.255.0.0'],
      ['just below 172.16.0.0/12', '172.15.255.255'],
      ['just above 172.16.0.0/12', '172.32.0.1'],
      ['just above 192.0.0.0/24', '192.0.1.0'],
      ['just above 192.0.2.0/24', '192.0.3.0'],
      ['just below 192.88.99.0/24', '192.88.98.255'],
      ['just above 192.88.99.0/24', '192.88.100.0'],
      ['just below 192.168.0.0/16', '192.167.255.255'],
      ['just above 192.168.0.0/16', '192.169.0.1'],
      ['just below 198.18.0.0/15', '198.17.255.255'],
      ['just above 198.18.0.0/15', '198.20.0.0'],
      ['just above 198.51.100.0/24', '198.51.101.0'],
      ['just above 203.0.113.0/24', '203.0.114.0'],
      ['just below 224.0.0.0/4', '223.255.255.255'],
      ['zero octet allowed without leading zero', '8.8.0.8'],
    ])('accepts public unicast IPv4 address (%s: %s)', (_label, ip) => {
      expect(isPublicUnicastIp(ip)).toBe(true);
    });

    it.each([
      ['empty string', ''],
      ['whitespace', ' 1.1.1.1 '],
      ['short IPv4 127.1', '127.1'],
      ['octal IPv4 0177.0.0.1', '0177.0.0.1'],
      ['hex IPv4 0x7f.0.0.1', '0x7f.0.0.1'],
      ['decimal integer IPv4', '2130706433'],
      ['leading zero in public octet', '01.1.1.1'],
      ['double zero octet', '1.00.1.1'],
      ['octet > 255', '256.1.1.1'],
      ['negative octet', '1.1.1.-1'],
      ['three octets', '1.1.1'],
      ['five octets', '1.1.1.1.1'],
      ['trailing dot', '1.1.1.1.'],
    ])('rejects non-canonical or malformed IPv4 (%s: %s)', (_label, ip) => {
      expect(isPublicUnicastIp(ip)).toBe(false);
    });
  });

  describe('isPublicUnicastIp — IPv6 parsing, zone IDs, embedded IPv4 & all 18 blocked CIDRs', () => {
    it.each([
      ['compressed global unicast Cloudflare', '2606:4700:4700::1111'],
      ['bracketed global unicast', '[2606:4700:4700::1111]'],
      ['expanded 8-hextet global unicast', '2606:4700:4700:0000:0000:0000:0000:1111'],
      ['mixed-case global unicast', '2606:4700:4700::AbCd'],
      ['Google DNS IPv6', '2001:4860:4860::8888'],
      ['Google edge IPv6', '2a00:1450:4001:828::200e'],
      ['2000::/3 lower boundary', '2000::1'],
      ['2000::/3 upper boundary', '3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'],
      ['outside 2001::/32 Teredo', '2001:1::1'],
      ['outside 2001:2::/48 benchmarking', '2001:2:1::1'],
      ['outside 2001:10::/28 & 2001:20::/28', '2001:30::1'],
      ['outside 2001:db8::/32 documentation', '2001:db9::1'],
      ['outside 2002::/16 6to4', '2003::1'],
    ])('accepts public global unicast IPv6 (%s: %s)', (_label, ip) => {
      expect(isPublicUnicastIp(ip)).toBe(true);
    });

    it.each([
      ['::/128 unspecified', '::'],
      ['::/128 expanded', '0000:0000:0000:0000:0000:0000:0000:0000'],
      ['::1/128 loopback', '::1'],
      ['::1/128 bracketed', '[::1]'],
      ['::1/128 expanded', '0:0:0:0:0:0:0:1'],
      ['::/96 IPv4-compatible loopback', '::127.0.0.1'],
      ['::/96 IPv4-compatible public embedded (fail-closed)', '::1.1.1.1'],
      ['::/96 IPv4-compatible hex', '::0:2'],
      ['::ffff:0:0/96 IPv4-mapped loopback', '::ffff:127.0.0.1'],
      ['::ffff:0:0/96 IPv4-mapped bracketed', '[::ffff:127.0.0.1]'],
      ['::ffff:0:0/96 IPv4-mapped hex', '::ffff:7f00:1'],
      ['::ffff:0:0/96 IPv4-mapped public embedded (fail-closed)', '::ffff:1.1.1.1'],
      ['::ffff:0:0:0/96 IPv4-translated start', '::ffff:0:0'],
      ['::ffff:0:0:0/96 IPv4-translated embedded', '::ffff:0:127.0.0.1'],
      ['64:ff9b::/96 NAT64 well-known private', '64:ff9b::10.0.0.1'],
      ['64:ff9b::/96 NAT64 well-known public embedded', '64:ff9b::93.184.216.34'],
      ['64:ff9b:1::/48 NAT64 local-use start', '64:ff9b:1::1'],
      ['64:ff9b:1::/48 NAT64 local-use end', '64:ff9b:1:ffff::1'],
      ['100::/64 discard-only start', '100::'],
      ['100::/64 discard-only mid', '100::1'],
      ['2001::/32 Teredo start', '2001::1'],
      ['2001::/32 Teredo end', '2001:0:ffff::1'],
      ['2001:2::/48 benchmarking start', '2001:2::1'],
      ['2001:2::/48 benchmarking end', '2001:2:0:ffff::1'],
      ['2001:10::/28 ORCHID start', '2001:10::1'],
      ['2001:10::/28 ORCHID end', '2001:1f:ffff::1'],
      ['2001:20::/28 ORCHIDv2 start', '2001:20::1'],
      ['2001:20::/28 ORCHIDv2 end', '2001:2f:ffff::1'],
      ['2001:db8::/32 documentation embedded IPv4', '2001:db8::192.168.1.1'],
      ['2001:db8::/32 documentation uppercase', '2001:DB8::1'],
      ['2001:db8::/32 documentation end', '2001:db8:ffff::1'],
      ['2002::/16 6to4 start', '2002::1'],
      ['2002::/16 6to4 loopback embedded', '2002:7f00:1::1'],
      ['fc00::/7 ULA fc00', 'fc00::1'],
      ['fc00::/7 ULA fd00', 'fd12:3456:789a::1'],
      ['fe80::/10 link-local start', 'fe80::1'],
      ['fe80::/10 link-local end', 'febf:ffff::1'],
      ['fec0::/10 deprecated site-local start', 'fec0::1'],
      ['fec0::/10 deprecated site-local end', 'feff:ffff::1'],
      ['ff00::/8 multicast start', 'ff00::1'],
      ['ff00::/8 multicast link', 'ff02::1'],
      ['non-2000::/3 unassigned 4000::', '4000::1'],
      ['non-2000::/3 unassigned 8000::', '8000::1'],
    ])('rejects blocked or non-global IPv6 (%s: %s)', (_label, ip) => {
      expect(isPublicUnicastIp(ip)).toBe(false);
    });

    it.each([
      ['raw zone ID', 'fe80::1%eth0'],
      ['percent-encoded zone ID in brackets', '[fe80::1%25eth0]'],
      ['zone ID on global unicast', '2606:4700:4700::1111%eth0'],
      ['unbalanced opening bracket', '[2606:4700:4700::1111'],
      ['unbalanced closing bracket', '2606:4700:4700::1111]'],
      ['triple colon', '2606:::1'],
      ['double :: compression', '2606:4700::1::1'],
      ['invalid hex digits', 'gggg::1'],
      ['too many hextets', '2001:2:3:4:5:6:7:8:9'],
      ['too few hextets without ::', '2001:2:3:4:5:6:7'],
      ['invalid embedded dotted-quad octet', '2606:4700::999.0.0.1'],
      ['leading zero in embedded dotted-quad', '2606:4700::010.0.0.1'],
      ['uncompressed embedded dotted-quad IPv4', '0:0:0:0:0:ffff:127.0.0.1'],
      ['compression :: with 8 explicit hextets', '1:2:3:4::5:6:7:8'],
    ])('rejects IPv6 zone IDs and malformed syntax (%s: %s)', (_label, ip) => {
      expect(isPublicUnicastIp(ip)).toBe(false);
    });
  });

  describe('isBlockedHostname', () => {
    it.each([
      ['empty string', ''],
      ['whitespace only', '   '],
      ['internal whitespace', 'bad host.example.com'],
      ['trailing dot on public domain', 'example.com.'],
      ['trailing dot on localhost', 'localhost.'],
      ['trailing dot on IPv4', '1.1.1.1.'],
      ['trailing dot on internal zone', 'metadata.google.internal.'],
      ['single-label localhost', 'localhost'],
      ['single-label uppercase LOCALHOST', 'LOCALHOST'],
      ['single-label redis', 'redis'],
      ['single-label postgres', 'postgres'],
      ['single-label metadata', 'metadata'],
      ['subdomain of localhost', 'app.localhost'],
      ['uppercase subdomain of localhost', 'APP.LOCALHOST'],
      ['.local domain', 'local'],
      ['subdomain of .local', 'printer.local'],
      ['.internal domain', 'internal'],
      ['Google metadata .internal', 'metadata.google.internal'],
      ['Docker host .internal', 'host.docker.internal'],
      ['uppercase .INTERNAL', 'SVC.INTERNAL'],
      ['home.arpa exact', 'home.arpa'],
      ['subdomain of home.arpa', 'router.home.arpa'],
      ['loopback IPv4', '127.0.0.1'],
      ['cloud metadata IPv4', '169.254.169.254'],
      ['bracketed IPv6 loopback', '[::1]'],
      ['bare IPv6 loopback', '::1'],
      ['short non-canonical IPv4', '127.1'],
      ['octal non-canonical IPv4', '0177.0.0.1'],
      ['hex non-canonical IPv4', '0x7f.0.0.1'],
      ['integer IPv4', '2130706433'],
    ])('blocks unsafe hostname (%s: %s)', (_label, hostname) => {
      expect(isBlockedHostname(hostname)).toBe(true);
    });

    it.each([
      ['standard public domain', 'claude.ai'],
      ['multi-label public domain', 'auth.example.com'],
      ['public domain containing local label', 'local.example.com'],
      ['public domain containing internal label', 'internal.example.com'],
      ['public IPv4 literal', '1.1.1.1'],
      ['public bracketed IPv6 literal', '[2606:4700:4700::1111]'],
    ])('allows public hostname (%s: %s)', (_label, hostname) => {
      expect(isBlockedHostname(hostname)).toBe(false);
    });
  });

  describe('assertPublicHttpsUrl', () => {
    it.each([
      'https://claude.ai/oauth/client.json',
      'https://1.1.1.1/client.json',
      'https://[2606:4700:4700::1111]/client.json',
    ])('returns URL for valid public HTTPS endpoint: %s', (rawUrl) => {
      const parsed = new URL(rawUrl);
      expect(assertPublicHttpsUrl(parsed)).toBe(parsed);
    });

    it.each([
      ['http scheme', 'http://claude.ai/client.json'],
      ['explicit non-443 port', 'https://claude.ai:8443/client.json'],
      ['userinfo username and password', 'https://user:pass@claude.ai/client.json'],
      ['userinfo username only', 'https://user@claude.ai/client.json'],
      ['fragment', 'https://claude.ai/client.json#frag'],
    ])('throws CimdValidationError(INVALID_REDIRECT) on %s', (_label, rawUrl) => {
      const parsed = new URL(rawUrl);
      let caught: unknown;
      try {
        assertPublicHttpsUrl(parsed);
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(CimdValidationError);
      const err = caught as CimdValidationError;
      expect(err.code).toBe('INVALID_REDIRECT');
      expect('cause' in err).toBe(false);
      expect(err.cause).toBeUndefined();
    });

    it.each([
      ['localhost', 'https://localhost/client.json'],
      ['subdomain.localhost', 'https://sub.localhost/client.json'],
      ['127.0.0.1', 'https://127.0.0.1/client.json'],
      ['169.254.169.254', 'https://169.254.169.254/latest/meta-data'],
      ['10.0.0.1', 'https://10.0.0.1/client.json'],
      ['172.16.0.1', 'https://172.16.0.1/client.json'],
      ['192.168.1.1', 'https://192.168.1.1/client.json'],
      ['100.64.0.1', 'https://100.64.0.1/client.json'],
      ['metadata.google.internal', 'https://metadata.google.internal/client.json'],
      ['trailing dot hostname', 'https://claude.ai./client.json'],
      ['[::1]', 'https://[::1]/client.json'],
      ['[fe80::1]', 'https://[fe80::1]/client.json'],
      ['[fc00::1]', 'https://[fc00::1]/client.json'],
      ['[::ffff:127.0.0.1]', 'https://[::ffff:127.0.0.1]/client.json'],
    ])('throws CimdValidationError(SSRF_BLOCKED) on %s', (_label, rawUrl) => {
      const parsed = new URL(rawUrl);
      let caught: unknown;
      try {
        assertPublicHttpsUrl(parsed);
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(CimdValidationError);
      const err = caught as CimdValidationError;
      expect(err.code).toBe('SSRF_BLOCKED');
      expect('cause' in err).toBe(false);
      expect(err.cause).toBeUndefined();
    });
  });
});
