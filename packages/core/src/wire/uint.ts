// The one reader of the numbers of a presentation form that a fixed-width
// field of the RDATA holds.
//
// A number that is too large for its field must not be read: written to
// the wire it keeps its low bits only, so a signature would be checked over
// one number and the record used with another. The range is that of
// strconv.ParseUint, which dnsdata-go uses.

import { DNSZonePresentationFormatError } from '../dns_exception';

export type UintBits = 8 | 16 | 32;

const DIGITS: Readonly<Record<10 | 16, RegExp>> = { 10: /^[0-9]+$/, 16: /^[0-9a-f]+$/i };

// read_uint reads text, all of it digits of radix, as a number that a field
// of the given width holds. It returns null for anything else: a sign,
// white space, other text, no text, or a number that is too large.
export function read_uint(text: string | undefined, bits: UintBits, radix: 10 | 16 = 10): number | null {
    if (text === undefined || !DIGITS[radix].test(text)) return null;
    const n = parseInt(text, radix);
    return n < 2 ** bits ? n : null;
}

// parse_uint is read_uint for the field named what of a record. Throws
// DNSZonePresentationFormatError where read_uint returns null.
export function parse_uint(text: string | undefined, bits: UintBits, what: string, radix: 10 | 16 = 10): number {
    const n = read_uint(text, bits, radix);
    if (n === null) {
        throw new DNSZonePresentationFormatError(`${what}: "${text ?? ''}" is not a number of ${bits} bits`);
    }
    return n;
}
