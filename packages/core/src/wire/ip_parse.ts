// Reading IP addresses in presentation form, shared by the encoders of A and
// AAAA records and of the SVCB ipv4hint and ipv6hint. They read what Go's
// net.ParseIP reads.

import { IPV4_LENGTH, IPV6_LENGTH } from './ip_format';
import { read_uint } from './uint';

const IPV6_GROUPS = IPV6_LENGTH / 2;

function is_all_numbers(ns: (number | null)[]): ns is number[] {
    return !ns.includes(null);
}

// parse_ipv4 returns the octets of an IPv4 address in dotted decimal, or null
// for anything else. A number with a zero in front is refused: some read it as
// octal.
export function parse_ipv4(addr: string): Uint8Array | null {
    const parts = addr.split('.');
    if (parts.length !== IPV4_LENGTH || parts.some((part) => /^0[0-9]/.test(part))) return null;
    const octets = parts.map((part) => read_uint(part, 8));
    return is_all_numbers(octets) ? Uint8Array.from(octets) : null;
}

// Returns addr with an IPv4 address at its end (RFC 4291 §2.2) written as two
// groups, or null when that is malformed.
function without_ipv4_tail(addr: string): string | null {
    const at = addr.lastIndexOf(':') + 1;
    if (at === 0 || !addr.includes('.')) return addr;
    const ip = parse_ipv4(addr.slice(at));
    if (ip === null) return null;
    return `${addr.slice(0, at)}${((ip[0] << 8) | ip[1]).toString(16)}:${((ip[2] << 8) | ip[3]).toString(16)}`;
}

// parse_ipv6 returns the 16 octets of an IPv6 address, or null for anything
// else.
export function parse_ipv6(text: string): Uint8Array | null {
    const addr = without_ipv4_tail(text);
    if (addr === null) return null;
    let groups: string[];

    if (addr.includes('::')) {
        const [left, right, more] = addr.split('::');
        if (more !== undefined) return null;
        const left_groups = left ? left.split(':') : [];
        const right_groups = right ? right.split(':') : [];
        const fill_count = IPV6_GROUPS - left_groups.length - right_groups.length;
        if (fill_count < 1) return null;
        groups = [...left_groups, ...Array<string>(fill_count).fill('0'), ...right_groups];
    } else {
        groups = addr.split(':');
    }
    if (groups.length !== IPV6_GROUPS || groups.some((group) => group.length > 4)) return null;

    const numbers = groups.map((group) => read_uint(group, 16, 16));
    if (!is_all_numbers(numbers)) return null;
    return Uint8Array.from(numbers.flatMap((n) => [n >> 8, n & 0xff]));
}
