// NAPTR Resource Record (RFC 3403)
//
// Wire format (RFC 3403 §4.1):
//   order(2) + preference(2) + flags(character-string) + services(character-string)
//   + regexp(character-string) + replacement(domain-name)
//
// Character-string: length(1) + data(variable), as per RFC 1035 §3.3.
//
// Presentation format:
//   order preference "flags" "services" "regexp" replacement
//
// Used for DDDS (Dynamic Delegation Discovery System) applications
// including ENUM (E.164 to URI mapping) and SIP.

import { WireBuilder } from '../../wire/dns_wire_util';
import { domain_name2wire } from '../../wire/dns_wire';
import { parse_uint } from '../../wire/uint';
import { character_string_octets } from '../character_string';
import { ResourceRecord, ResourceRecordHandler } from '../dns_zone';
import { DNSZonePresentationFormatError } from '../../dns_exception';

export class DNSRR_NAPTR extends ResourceRecordHandler {
    readonly order: number;
    readonly preference: number;
    readonly flags: string;
    readonly services: string;
    readonly regexp: string;
    readonly replacement: string;

    constructor(rr: ResourceRecord | null, value: string) {
        super(rr);
        // Parse: order preference "flags" "services" "regexp" replacement
        // Flags, services, and regexp are quoted strings; replacement is a domain name.
        const result = parseNAPTR(value);
        this.order = result.order;
        this.preference = result.preference;
        this.flags = result.flags;
        this.services = result.services;
        this.regexp = result.regexp;
        this.replacement = result.replacement;
    }

    // RFC 3403 §4.1: Wire format
    get_wire_body(builder: WireBuilder): void {
        const fields = [
            character_string_octets(this.flags, 'NAPTR flags'),
            character_string_octets(this.services, 'NAPTR services'),
            character_string_octets(this.regexp, 'NAPTR regexp'),
            domain_name2wire(this.replacement), // not compressed
        ];
        builder.append_uint16(2 + 2 + fields.reduce((sum, field) => sum + field.length, 0));
        builder.append_uint16(this.order);
        builder.append_uint16(this.preference);
        for (const field of fields) builder.append_bytes(field);
    }

    clone(): DNSRR_NAPTR {
        return new DNSRR_NAPTR(this._rr, this.source_value);
    }
}

// Parse NAPTR presentation format
// RFC 3403 §4.1: order preference "flags" "services" "regexp" replacement
function parseNAPTR(value: string): {
    order: number; preference: number; flags: string;
    services: string; regexp: string; replacement: string;
} {
    const trimmed = value.trim();
    let pos = 0;

    // Parse order (integer)
    const orderMatch = trimmed.substring(pos).match(/^(\d+)\s+/);
    if (!orderMatch) {
        throw new DNSZonePresentationFormatError("NAPTR: invalid format: " + value);
    }
    const order = parse_uint(orderMatch[1], 16, 'NAPTR order');
    pos += orderMatch[0].length;

    // Parse preference (integer)
    const prefMatch = trimmed.substring(pos).match(/^(\d+)\s+/);
    if (!prefMatch) {
        throw new DNSZonePresentationFormatError("NAPTR: invalid format: " + value);
    }
    const preference = parse_uint(prefMatch[1], 16, 'NAPTR preference');
    pos += prefMatch[0].length;

    // Parse three quoted strings: flags, services, regexp
    const flags = parseQuotedString(trimmed, pos);
    pos = flags.nextPos;

    const services = parseQuotedString(trimmed, pos);
    pos = services.nextPos;

    const regexp = parseQuotedString(trimmed, pos);
    pos = regexp.nextPos;

    // Parse replacement (domain name) - remainder of the string
    const replacement = trimmed.substring(pos).trim().split(/\s+/)[0];
    if (!replacement) {
        throw new DNSZonePresentationFormatError("NAPTR: missing replacement: " + value);
    }

    return { order, preference, flags: flags.value, services: services.value, regexp: regexp.value, replacement };
}

// The \r is what is left of a CR LF within parentheses.
const BLANK = /[ \t\r]/;

// Parse a quoted string at position, returns value and next position after closing quote + blanks.
// A line end is not a blank: it ends the record (RFC 1035 §5.1).
function parseQuotedString(s: string, pos: number): { value: string; nextPos: number } {
    while (pos < s.length && BLANK.test(s[pos])) pos++;

    if (pos >= s.length || s[pos] !== '"') {
        throw new DNSZonePresentationFormatError("NAPTR: expected quoted string at position " + pos);
    }
    pos++; // skip opening quote

    let value = '';
    while (pos < s.length && s[pos] !== '"') {
        if (s[pos] === '\\' && pos + 1 < s.length) {
            pos++;
            value += s[pos];
        } else {
            value += s[pos];
        }
        pos++;
    }

    if (pos >= s.length) {
        throw new DNSZonePresentationFormatError("NAPTR: unterminated quoted string");
    }
    pos++; // skip closing quote

    while (pos < s.length && BLANK.test(s[pos])) pos++;

    return { value, nextPos: pos };
}

