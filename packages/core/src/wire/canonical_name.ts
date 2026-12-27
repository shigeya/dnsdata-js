// The one spelling of a domain name that every module compares names and
// looks them up by. Ports dnsdata-go `internal/dnsname`.
//
// Two names are the same when their canonical wire forms are (RFC 4034
// §6.2), the octets an RRSIG covers. Only ASCII letters are case-folded
// (RFC 4343); String.prototype.toLowerCase also maps letters outside
// ASCII, such as U+212A to "k", and so takes different names for one.

import { DNSWireError } from '../dns_exception';
import { domain_name2wire, wire2domain_name } from './dns_wire';
import { is_fully_qualified, split_labels } from './escape';

// A fully qualified name of printable ASCII without capitals, escapes or
// empty labels: its own canonical spelling.
const PLAIN_NAME = /^(?:[!-\-/-@[\]-~]{1,63}\.)+$/;
const MAX_PLAIN_LENGTH = 254;
const PRINTABLE_ASCII = /^[ -~]*$/;

const ROOT = '.';
const ROOT_WIRE = new Uint8Array([0]);

// canonical_name returns the canonical spelling of name: fully qualified,
// ASCII letters in lower case, and each octet written as it is or as the
// escape a name read off the wire gets (RFC 1035 §5.1). "" is the root. An
// empty label at the start is left out, as domain_name2wire does:
// ".example.com." is "example.com.".
//
// A name with no wire form (a malformed escape, an empty label after the
// first, a label or a name that is too long, a character that is no octet)
// is returned with its ASCII letters in lower case and a final dot. It
// equals no well-formed name.
export function canonical_name(name: string): string {
    if (name === ROOT || name === '') return ROOT;
    if (name.length <= MAX_PLAIN_LENGTH && PLAIN_NAME.test(name)) return name;
    try {
        const wire = domain_name2wire(name);
        return wire2domain_name(is_fully_qualified(name) ? wire : new Uint8Array([...wire, ...ROOT_WIRE]));
    } catch (e: unknown) {
        if (!(e instanceof DNSWireError)) throw e;
        const lower = ascii_lower(name);
        return is_fully_qualified(lower) ? lower : lower + ROOT;
    }
}

// canonical_labels returns the labels of name's canonical spelling,
// left-most first, still in presentation form. The root has none.
export function canonical_labels(name: string): string[] {
    return split_labels(canonical_name(name));
}

// ascii_lower lower-cases the ASCII letters of s and leaves every other
// code unit as it is.
export function ascii_lower(s: string): string {
    return s.replace(/[A-Z]/g, (c) => c.toLowerCase());
}

// ascii_upper upper-cases the ASCII letters of s and leaves every other
// code unit as it is.
export function ascii_upper(s: string): string {
    // toUpperCase, much the faster, does just that where all of s is ASCII.
    return PRINTABLE_ASCII.test(s) ? s.toUpperCase() : s.replace(/[a-z]/g, (c) => c.toUpperCase());
}
