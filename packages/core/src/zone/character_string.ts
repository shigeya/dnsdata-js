// Reading RFC 1035 <character-string>s in presentation form (the value of a
// TXT or CAA record, and of an SvcParam) and writing them. This module stays free of zone
// imports so that dns_zone.ts can depend on it without an import cycle.

import { DNSZoneRDataFormatError } from '../dns_exception';

const MAX_OCTET = 255;

export function is_txt_space(ch: string): boolean {
    return ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r';
}

// Returns the UTF-8 octets of the character at value[i] and its length
// in UTF-16 code units.
function char_octets(value: string, i: number): [Uint8Array, number] {
    const ch = String.fromCodePoint(value.codePointAt(i) ?? 0);
    return [Buffer.from(ch, 'utf8'), ch.length];
}

// Decodes the escape after a backslash at value[i]: three decimal digits
// are one octet (\DDD), anything else is taken literally. Returns the
// octets and the number of code units consumed.
function parse_txt_escape(value: string, i: number): [Uint8Array, number] {
    const ddd = value.substring(i, i + 3);
    if (/^\d{3}$/.test(ddd)) {
        const v = parseInt(ddd, 10);
        if (v > MAX_OCTET) throw new DNSZoneRDataFormatError(`\\${ddd} is not an octet`);
        return [Uint8Array.of(v), 3];
    }
    return char_octets(value, i);
}

// Tokenises a TXT presentation value into character-strings as octets:
// quoted strings and bare whitespace-delimited tokens, both with
// RFC 1035 §5.1 escapes (\DDD is one octet, \X is X). Matches
// dnsdata-go parseTXTValue. Throws DNSZoneRDataFormatError for a \DDD
// above 255.
export function parse_txt_value(value: string): Uint8Array[] {
    const result: Uint8Array[] = [];
    let i = 0;
    while (i < value.length) {
        while (i < value.length && is_txt_space(value[i])) i++;
        if (i >= value.length) break;
        const quoted = value[i] === '"';
        if (quoted) i++;
        const octets: number[] = [];
        while (i < value.length) {
            const ch = value[i];
            if (quoted ? ch === '"' : is_txt_space(ch)) break;
            const [bytes, width] = ch === '\\' && i + 1 < value.length
                ? parse_txt_escape(value, i + 1)
                : char_octets(value, i);
            octets.push(...bytes);
            i += ch === '\\' && i + 1 < value.length ? 1 + width : width;
        }
        if (quoted && i < value.length) i++; // closing quote
        result.push(Uint8Array.from(octets));
    }
    return result;
}

// character_string_octets returns text, the field named what, as a
// <character-string> of the wire format (RFC 1035 §3.3): one octet with the
// length, then the text in UTF-8. Throws DNSZoneRDataFormatError when that
// octet does not hold the length: it would keep the low bits only.
export function character_string_octets(text: string, what: string): Uint8Array {
    const octets = Buffer.from(text, 'utf8');
    if (octets.length > MAX_OCTET) {
        throw new DNSZoneRDataFormatError(`${what}: ${octets.length} octets, more than ${MAX_OCTET}`);
    }
    return Uint8Array.of(octets.length, ...octets);
}

// split_quoted_fields splits value at the white space that is neither in
// double quotes nor escaped. Returns null when a quote is not closed.
export function split_quoted_fields(value: string): string[] | null {
    const fields: string[] = [];
    let start = -1;
    let in_quote = false;
    for (let i = 0; i < value.length; i++) {
        const ch = value[i];
        if (!in_quote && is_txt_space(ch)) {
            if (start >= 0) fields.push(value.slice(start, i));
            start = -1;
            continue;
        }
        if (start < 0) start = i;
        if (ch === '\\') i++; // the character after it does not end the field
        else if (ch === '"') in_quote = !in_quote;
    }
    if (in_quote) return null;
    if (start >= 0) fields.push(value.slice(start));
    return fields;
}
