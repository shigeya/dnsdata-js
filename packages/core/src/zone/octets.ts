// The octets that a value holds as hexadecimal or base64, for the handlers of
// the records with a digest, a certificate or a key. Buffer.from reads up to
// the first character that it does not know, so a damaged value would give
// other octets instead of an error.

import { decode_base64, decode_hex } from '../dnssec/presentation';
import { DNSZonePresentationFormatError } from '../dns_exception';

function strip_white_space(text: string): string {
    return text.replace(/\s+/g, '');
}

// parse_hex reads the field named what, which white space may split. Throws
// DNSZonePresentationFormatError when it is not hexadecimal.
export function parse_hex(text: string, what: string): Uint8Array {
    const octets = decode_hex(strip_white_space(text));
    if (octets === null) throw new DNSZonePresentationFormatError(`${what}: "${text}" is not hexadecimal`);
    return octets;
}

// parse_base64 reads the field named what, which white space may split. Throws
// DNSZonePresentationFormatError when it is not base64 with its padding.
export function parse_base64(text: string, what: string): Uint8Array {
    const octets = decode_base64(strip_white_space(text));
    if (octets === null) throw new DNSZonePresentationFormatError(`${what}: "${text}" is not base64`);
    return octets;
}
