// DANE Resource Records (TLSA / SMIMEA)
//
// RFC 6698 (TLSA), RFC 8162 (SMIMEA)
// Both share identical wire format:
//   usage(1) + selector(1) + matching_type(1) + certificate_association_data(variable)

import { WireBuilder } from '../../wire/dns_wire_util';
import { parse_uint } from '../../wire/uint';
import { parse_hex } from '../octets';
import { ResourceRecord, ResourceRecordHandler } from '../dns_zone';
import { DNSZonePresentationFormatError } from '../../dns_exception';

// The three numbers and the hex, which may hold the \r of a CR LF within
// parentheses (`.` does not match it).
const VALUE = /^(\d+)\s+(\d+)\s+(\d+)\s+([^\n]+)$/;

export class DNSRR_TLSA extends ResourceRecordHandler {
    readonly usage: number;
    readonly selector: number;
    readonly matching_type: number;
    readonly certificate_association_data: Uint8Array;

    constructor(rr: ResourceRecord | null, value: string) {
        super(rr);
        // Parse: "{usage} {selector} {matching_type} {hex_data}"
        const m = value.trim().match(VALUE);
        if (!m) throw new DNSZonePresentationFormatError("TLSA: Presentation format error: " + value);

        this.usage = parse_uint(m[1], 8, 'TLSA usage');
        this.selector = parse_uint(m[2], 8, 'TLSA selector');
        this.matching_type = parse_uint(m[3], 8, 'TLSA matching type');
        this.certificate_association_data = parse_hex(m[4], 'TLSA data');
    }

    // TLSA RDATA wire: rdlen(2) + usage(1) + selector(1) + matching_type(1) + data
    get_wire_body(builder: WireBuilder): void {
        builder.append_uint16(3 + this.certificate_association_data.length);
        builder.append_uint8(this.usage);
        builder.append_uint8(this.selector);
        builder.append_uint8(this.matching_type);
        builder.append_bytes(this.certificate_association_data);
    }

    clone(): DNSRR_TLSA {
        return new DNSRR_TLSA(this._rr, this.source_value);
    }
}

export class DNSRR_SMIMEA extends ResourceRecordHandler {
    readonly usage: number;
    readonly selector: number;
    readonly matching_type: number;
    readonly certificate_association_data: Uint8Array;

    constructor(rr: ResourceRecord | null, value: string) {
        super(rr);
        // Parse: "{usage} {selector} {matching_type} {hex_data}"
        const m = value.trim().match(VALUE);
        if (!m) throw new DNSZonePresentationFormatError("SMIMEA: Presentation format error: " + value);

        this.usage = parse_uint(m[1], 8, 'SMIMEA usage');
        this.selector = parse_uint(m[2], 8, 'SMIMEA selector');
        this.matching_type = parse_uint(m[3], 8, 'SMIMEA matching type');
        this.certificate_association_data = parse_hex(m[4], 'SMIMEA data');
    }

    // SMIMEA RDATA wire: rdlen(2) + usage(1) + selector(1) + matching_type(1) + data
    get_wire_body(builder: WireBuilder): void {
        builder.append_uint16(3 + this.certificate_association_data.length);
        builder.append_uint8(this.usage);
        builder.append_uint8(this.selector);
        builder.append_uint8(this.matching_type);
        builder.append_bytes(this.certificate_association_data);
    }

    clone(): DNSRR_SMIMEA {
        return new DNSRR_SMIMEA(this._rr, this.source_value);
    }
}

// Register handlers
