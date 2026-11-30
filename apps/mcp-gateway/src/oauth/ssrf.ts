import { CimdValidationError } from './cimd-error.js';

const CANONICAL_IPV4_OCTET_RE = /^(?:0|[1-9]\d{0,2})$/;
const HEX_HEXTET_RE = /^[0-9a-fA-F]{1,4}$/;
const NUMERIC_OR_HEX_LABEL_RE = /^(?:\d+|0x[0-9a-f]+)$/;
const RESERVED_ZONES = ['localhost', 'local', 'internal', 'home.arpa'] as const;

function ipv4Cidr(
  a: number,
  b: number,
  c: number,
  d: number,
  prefix: number,
): readonly [number, number] {
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  const network = (((a << 24) | (b << 16) | (c << 8) | d) & mask) >>> 0;
  return [network, mask] as const;
}

const BLOCKED_IPV4_CIDRS: readonly (readonly [number, number])[] = [
  ipv4Cidr(0, 0, 0, 0, 8), // RFC 1122 Current network / "this host"
  ipv4Cidr(10, 0, 0, 0, 8), // RFC 1918 Private-Use
  ipv4Cidr(100, 64, 0, 0, 10), // RFC 6598 Shared Address Space / CGNAT
  ipv4Cidr(127, 0, 0, 0, 8), // RFC 1122 Loopback
  ipv4Cidr(169, 254, 0, 0, 16), // RFC 3927 Link-Local & Cloud Instance Metadata
  ipv4Cidr(172, 16, 0, 0, 12), // RFC 1918 Private-Use
  ipv4Cidr(192, 0, 0, 0, 24), // RFC 6890 IETF Protocol Assignments
  ipv4Cidr(192, 0, 2, 0, 24), // RFC 5737 Documentation TEST-NET-1
  ipv4Cidr(192, 88, 99, 0, 24), // RFC 7526 Deprecated 6to4 Relay Anycast
  ipv4Cidr(192, 168, 0, 0, 16), // RFC 1918 Private-Use
  ipv4Cidr(198, 18, 0, 0, 15), // RFC 2544 Benchmarking
  ipv4Cidr(198, 51, 100, 0, 24), // RFC 5737 Documentation TEST-NET-2
  ipv4Cidr(203, 0, 113, 0, 24), // RFC 5737 Documentation TEST-NET-3
  ipv4Cidr(224, 0, 0, 0, 4), // RFC 5771 Multicast
  ipv4Cidr(240, 0, 0, 0, 4), // RFC 1112 Reserved & Broadcast
];

function parseCanonicalIpv4(input: string): number | null {
  const parts = input.split('.');
  if (parts.length !== 4) {
    return null;
  }

  let packed = 0;
  for (const part of parts) {
    if (!CANONICAL_IPV4_OCTET_RE.test(part)) {
      return null;
    }
    const octet = Number(part);
    if (octet > 255) {
      return null;
    }
    packed = ((packed << 8) | octet) >>> 0;
  }

  return packed;
}

function parseHextetGroup(tokens: readonly string[]): number[] | null {
  const hextets: number[] = [];
  for (const token of tokens) {
    if (!HEX_HEXTET_RE.test(token)) {
      return null;
    }
    hextets.push(Number.parseInt(token, 16));
  }
  return hextets;
}

function parseIpv6(input: string): bigint | null {
  let raw = input;
  const startsBracket = raw.startsWith('[');
  const endsBracket = raw.endsWith(']');
  if (startsBracket || endsBracket) {
    if (!startsBracket || !endsBracket) {
      return null;
    }
    raw = raw.slice(1, -1);
  }

  if (raw.length === 0 || raw.includes('%') || !raw.includes(':')) {
    return null;
  }

  const compressionParts = raw.split('::');
  if (compressionParts.length > 2) {
    return null;
  }

  const hasCompression = compressionParts.length === 2;
  const leftStr = compressionParts[0] ?? '';
  const rightStr = hasCompression ? (compressionParts[1] ?? '') : '';

  const leftTokens = leftStr === '' ? [] : leftStr.split(':');
  const rightTokens = rightStr === '' ? [] : rightStr.split(':');

  // Embedded dotted-quad IPv4 may appear only as the final trailing token.
  const trailingTokens = hasCompression ? rightTokens : leftTokens;
  let embeddedIpv4Hextets: readonly [number, number] | null = null;
  const lastTrailingToken = trailingTokens[trailingTokens.length - 1];
  if (lastTrailingToken !== undefined && lastTrailingToken.includes('.')) {
    const ipv4 = parseCanonicalIpv4(lastTrailingToken);
    if (ipv4 === null) {
      return null;
    }
    trailingTokens.pop();
    embeddedIpv4Hextets = [(ipv4 >>> 16) & 0xffff, ipv4 & 0xffff];
  }

  const leftHextets = parseHextetGroup(leftTokens);
  const rightHextets = parseHextetGroup(rightTokens);
  if (leftHextets === null || rightHextets === null) {
    return null;
  }

  if (embeddedIpv4Hextets !== null) {
    if (hasCompression) {
      rightHextets.push(embeddedIpv4Hextets[0], embeddedIpv4Hextets[1]);
    } else {
      leftHextets.push(embeddedIpv4Hextets[0], embeddedIpv4Hextets[1]);
    }
  }

  const totalExplicit = leftHextets.length + rightHextets.length;
  let fullHextets: number[];
  if (hasCompression) {
    const missing = 8 - totalExplicit;
    if (missing < 1) {
      return null;
    }
    fullHextets = [...leftHextets, ...new Array<number>(missing).fill(0), ...rightHextets];
  } else {
    if (totalExplicit !== 8) {
      return null;
    }
    fullHextets = leftHextets;
  }

  let value = 0n;
  for (const hextet of fullHextets) {
    value = (value << 16n) | BigInt(hextet);
  }
  return value;
}

function ipv6Cidr(cidrAddress: string, prefix: number): readonly [bigint, bigint] {
  const addr = parseIpv6(cidrAddress);
  const shift = BigInt(128 - prefix);
  const mask = ((1n << 128n) - 1n) ^ ((1n << shift) - 1n);
  return [(addr ?? 0n) & mask, mask] as const;
}

const IPV6_GLOBAL_UNICAST = ipv6Cidr('2000::', 3);

const BLOCKED_IPV6_CIDRS: readonly (readonly [bigint, bigint])[] = [
  ipv6Cidr('::', 128), // RFC 4291 Unspecified
  ipv6Cidr('::1', 128), // RFC 4291 Loopback
  ipv6Cidr('::', 96), // Deprecated IPv4-compatible IPv6
  ipv6Cidr('::ffff:0:0', 96), // IPv4-mapped IPv6
  ipv6Cidr('::ffff:0:0:0', 96), // RFC 2765 / RFC 6890 IPv4-translated IPv6
  ipv6Cidr('64:ff9b::', 96), // RFC 6052 NAT64 Well-Known Prefix
  ipv6Cidr('64:ff9b:1::', 48), // RFC 8215 NAT64 Local-Use Prefix
  ipv6Cidr('100::', 64), // RFC 6666 Discard-Only Address Block
  ipv6Cidr('2001::', 32), // RFC 4380 Teredo Tunneling
  ipv6Cidr('2001:2::', 48), // RFC 5180 Benchmarking
  ipv6Cidr('2001:10::', 28), // RFC 4843 Deprecated ORCHID
  ipv6Cidr('2001:20::', 28), // RFC 7343 ORCHIDv2
  ipv6Cidr('2001:db8::', 32), // RFC 3849 Documentation
  ipv6Cidr('2002::', 16), // RFC 3056 / RFC 7526 6to4
  ipv6Cidr('fc00::', 7), // RFC 4193 Unique Local Addresses
  ipv6Cidr('fe80::', 10), // RFC 4291 Link-Local Unicast
  ipv6Cidr('fec0::', 10), // RFC 3879 Deprecated Site-Local
  ipv6Cidr('ff00::', 8), // RFC 4291 Multicast
];

/**
 * Classifies whether an IPv4 or IPv6 address (with optional `[...]` brackets for IPv6)
 * is a strictly public, globally routable unicast address. Fails closed on non-canonical or reserved inputs.
 */
export function isPublicUnicastIp(ip: string): boolean {
  if (ip.includes(':') || ip.startsWith('[') || ip.endsWith(']')) {
    const addr = parseIpv6(ip);
    if (addr === null) {
      return false;
    }

    const [globalNet, globalMask] = IPV6_GLOBAL_UNICAST;
    if ((addr & globalMask) !== globalNet) {
      return false;
    }

    for (const [net, mask] of BLOCKED_IPV6_CIDRS) {
      if ((addr & mask) === net) {
        return false;
      }
    }

    return true;
  }

  const ipv4 = parseCanonicalIpv4(ip);
  if (ipv4 === null) {
    return false;
  }

  for (const [net, mask] of BLOCKED_IPV4_CIDRS) {
    if ((ipv4 & mask) >>> 0 === net) {
      return false;
    }
  }

  return true;
}

/**
 * Returns `true` when a hostname is empty, has whitespace or a trailing dot, is a single-label
 * internal name, belongs to reserved local/internal zones, or resolves syntactically to a non-public IP.
 */
export function isBlockedHostname(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase();
  if (normalized.length === 0 || /\s/.test(normalized) || normalized.endsWith('.')) {
    return true;
  }

  if (normalized.startsWith('[') || normalized.endsWith(']') || normalized.includes(':')) {
    return !isPublicUnicastIp(normalized);
  }

  const labels = normalized.split('.');
  const lastLabel = labels[labels.length - 1] ?? '';
  if (NUMERIC_OR_HEX_LABEL_RE.test(lastLabel)) {
    return !isPublicUnicastIp(normalized);
  }

  if (!normalized.includes('.')) {
    return true;
  }

  for (const zone of RESERVED_ZONES) {
    if (normalized === zone || normalized.endsWith(`.${zone}`)) {
      return true;
    }
  }

  return false;
}

/**
 * Validates that a parsed URL targets a public HTTPS endpoint on the default port without
 * embedded credentials or fragments, throwing `CimdValidationError` on protocol or SSRF violations.
 */
export function assertPublicHttpsUrl(url: URL): URL {
  if (
    url.protocol !== 'https:' ||
    url.port !== '' ||
    url.username !== '' ||
    url.password !== '' ||
    url.hash !== ''
  ) {
    throw new CimdValidationError(
      'INVALID_REDIRECT',
      'CIMD target URL must use HTTPS on default port without credentials or fragment',
    );
  }

  if (isBlockedHostname(url.hostname)) {
    throw new CimdValidationError(
      'SSRF_BLOCKED',
      'CIMD target host is not a public HTTPS endpoint',
    );
  }

  return url;
}
