// RFC 1035 §5.1 escapes in domain names in presentation form (UF-014).
//
// Ports dnsdata-go `wire/escape.go`. A name in presentation form holds
// each label octet as one UTF-16 code unit (0x00–0xff); these helpers
// escape the octets for presentation and read the escapes back.

import { DNSWireBadEscapeError, DNSWireError } from '../dns_exception';

// Presentation bounds: octets outside PRINTABLE_MIN..PRINTABLE_MAX are
// written as \DDD.
const PRINTABLE_MIN = 0x21;
const PRINTABLE_MAX = 0x7e;
const ESCAPE_DIGITS = 3;
const MAX_OCTET = 255;
export const MAX_ASCII = 0x7f;
const BACKSLASH = 0x5c;
const DOT = 0x2e;

// escape_label returns one label's octets in presentation form: '.' and
// '\' as \. and \\, any octet outside 0x21–0x7e as \DDD, the rest as they
// are.
export function escape_label(octets: Uint8Array): string {
    let out = '';
    for (const c of octets) {
        if (c === DOT || c === BACKSLASH) {
            out += '\\' + String.fromCharCode(c);
        } else if (c < PRINTABLE_MIN || c > PRINTABLE_MAX) {
            out += '\\' + c.toString(10).padStart(ESCAPE_DIGITS, '0');
        } else {
            out += String.fromCharCode(c);
        }
    }
    return out;
}

export interface UnescapedOctet {
    readonly octet: number;
    readonly next: number;
}

function is_digit(c: string): boolean {
    return c >= '0' && c <= '9';
}

// unescape_at reads the escape that starts with the backslash at
// name[i] and returns its octet and the index after it.
export function unescape_at(name: string, i: number): UnescapedOctet {
    if (i + 1 >= name.length) {
        throw new DNSWireBadEscapeError(`backslash at the end of "${name}"`);
    }
    if (name.charCodeAt(i + 1) > MAX_ASCII) {
        throw new DNSWireError(`"${name[i + 1]}" is not ASCII in "${name}"`);
    }
    if (!is_digit(name[i + 1])) {
        return { octet: name.charCodeAt(i + 1), next: i + 2 };
    }
    const digits = name.slice(i + 1, i + 1 + ESCAPE_DIGITS);
    if (digits.length < ESCAPE_DIGITS || ![...digits].every(is_digit)) {
        throw new DNSWireBadEscapeError(`short \\DDD in "${name}"`);
    }
    const v = Number(digits);
    if (v > MAX_OCTET) {
        throw new DNSWireBadEscapeError(`\\${digits} in "${name}"`);
    }
    return { octet: v, next: i + 1 + ESCAPE_DIGITS };
}

// unescape_label returns the octets of one label in presentation form
// (as split_labels returns it), with its escapes read, one code unit per
// octet.
export function unescape_label(label: string): string {
    let out = '';
    for (let i = 0; i < label.length;) {
        if (label.charCodeAt(i) !== BACKSLASH) {
            out += label[i];
            i++;
            continue;
        }
        const { octet, next } = unescape_at(label, i);
        out += String.fromCharCode(octet);
        i = next;
    }
    return out;
}

// is_fully_qualified reports whether a name in presentation form ends
// with a dot that is not escaped (`a.` and `a\\.` do, `a\.` does not).
export function is_fully_qualified(name: string): boolean {
    if (!name.endsWith('.')) return false;
    let backslashes = 0;
    for (let i = name.length - 2; i >= 0 && name.charCodeAt(i) === BACKSLASH; i--) {
        backslashes++;
    }
    return backslashes % 2 === 0;
}

// trim_final_dot returns name without its final dot when that dot is not
// escaped (is_fully_qualified), and name as it is otherwise: `a.` gives
// `a`, `a\.` stays `a\.`. Mirrors dnsdata-go `wire.TrimFinalDot`.
export function trim_final_dot(name: string): string {
    return is_fully_qualified(name) ? name.slice(0, -1) : name;
}

// split_labels splits a name in presentation form into its labels,
// left-most first, still in presentation form. Only a dot that is not
// escaped separates labels, and a final such dot (the root) is dropped;
// the root, "." or "", has no labels. A malformed escape is left in the
// label it is in.
export function split_labels(name: string): string[] {
    const labels: string[] = [];
    let start = 0;
    for (let i = 0; i < name.length; i++) {
        const c = name.charCodeAt(i);
        if (c === BACKSLASH) {
            i++; // the escaped octet, or the first digit of \DDD, is not a separator
        } else if (c === DOT) {
            labels.push(name.slice(start, i));
            start = i + 1;
        }
    }
    if (start < name.length) {
        labels.push(name.slice(start));
    }
    if (labels.length === 1 && labels[0] === '') {
        return [];
    }
    return labels;
}
