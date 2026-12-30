// NSEC record handler. Ports dnsdata-go `dnssec/nsec.go`.
//
// The static encode_type_bitmap / decode_type_bitmap helpers live on
// this class because they are RFC 4034 §4.1.2 primitives — NSEC3
// (RFC 5155) and CSYNC (RFC 7477) both reuse the same bitmap layout
// and import them from here.

import { WireBuilder } from '../wire/dns_wire_util';
import { domain_name2wire_preserve_case } from '../wire/dns_wire';
import { StringToRRType } from '../types/dns_type_table';
import { ResourceRecord, ResourceRecordHandler } from '../zone/dns_zone';
import { DNSZonePresentationFormatError } from '../dns_exception';
import { compare_canonical_names, equal_canonical_names } from './dnssec_util';
import { split_fields } from './presentation';

const TYPE_NS    = StringToRRType('NS');
const TYPE_DS    = StringToRRType('DS');
const TYPE_SOA   = StringToRRType('SOA');
const TYPE_CNAME = StringToRRType('CNAME');
const TYPE_NSEC  = StringToRRType('NSEC');
const TYPE_RRSIG = StringToRRType('RRSIG');

// The number and the length in front of each window of a type bitmap.
const WINDOW_HEADER_OCTETS = 2;

// bitmap_proves_no_data is proves_no_data for the type bitmap of n, an
// NSEC or NSEC3.
export function bitmap_proves_no_data(n: { covers_type(type: number): boolean }, qtype: number): boolean {
    if (n.covers_type(qtype)) return false;
    // A CNAME at the name does not stand in for these: the absence of
    // qtype in the bitmap is itself the proof.
    if (qtype === TYPE_CNAME || qtype === TYPE_NSEC || qtype === TYPE_RRSIG) return true;
    return !n.covers_type(TYPE_CNAME);
}

// bitmap_proves_no_ds is proves_no_ds for the type bitmap of n, an NSEC or
// NSEC3.
export function bitmap_proves_no_ds(n: { covers_type(type: number): boolean }): boolean {
    return n.covers_type(TYPE_NS) && ![TYPE_DS, TYPE_SOA, TYPE_CNAME].some((t) => n.covers_type(t));
}

export class DNSRR_NSEC extends ResourceRecordHandler {
    readonly next_domain: string;
    readonly type_bitmap: Uint8Array;
    readonly covered_types: number[];

    constructor(rr: ResourceRecord | null, value: string) {
        super(rr);
        // Parse: "{next_domain} [type1] [type2] ..."
        const parts = split_fields(value);
        if (parts.length < 1) throw new DNSZonePresentationFormatError("NSEC: Presentation format error: " + value);

        this.next_domain = parts[0];
        this.covered_types = [];
        for (let i = 1; i < parts.length; i++) {
            try {
                this.covered_types.push(StringToRRType(parts[i]));
            } catch (_) {
                // Ignore unknown types. The bitmap, which the signature
                // covers, is without them too, so an NSEC that has more
                // types than were read does not verify.
            }
        }
        this.covered_types.sort((a, b) => a - b);
        this.type_bitmap = DNSRR_NSEC.encode_type_bitmap(this.covered_types);
    }

    // Encode type bitmap per RFC 4034 §4.1.2, of types in any order.
    static encode_type_bitmap(types: number[]): Uint8Array {
        const sorted = types.map((t) => t & 0xffff).sort((a, b) => a - b);
        // The last type of a window (high byte) has its last octet.
        const ends_window = (i: number): boolean => i + 1 === sorted.length || sorted[i + 1] >> 8 !== sorted[i] >> 8;
        const bitmap_length = (last: number): number => ((last & 0xff) >> 3) + 1;

        let total = 0;
        for (let i = 0; i < sorted.length; i++) {
            if (ends_window(i)) total += WINDOW_HEADER_OCTETS + bitmap_length(sorted[i]);
        }
        const result = new Uint8Array(total);
        let window = 0; // where the window of sorted[i] starts
        for (let i = 0; i < sorted.length; i++) {
            const offset = sorted[i] & 0xff;
            result[window + WINDOW_HEADER_OCTETS + (offset >> 3)] |= 0x80 >> (offset & 7);
            if (!ends_window(i)) continue;
            result[window] = sorted[i] >> 8;
            result[window + 1] = bitmap_length(sorted[i]);
            window += WINDOW_HEADER_OCTETS + result[window + 1];
        }
        return result;
    }

    // Decode type bitmap per RFC 4034 §4.1.2.
    static decode_type_bitmap(bitmap: Uint8Array): number[] {
        const types: number[] = [];
        let pos = 0;
        while (pos < bitmap.length) {
            const window = bitmap[pos++];
            const len = bitmap[pos++];
            for (let i = 0; i < len; i++) {
                const byte = bitmap[pos + i];
                for (let bit = 0; bit < 8; bit++) {
                    if (byte & (0x80 >> bit)) {
                        types.push((window << 8) | (i * 8 + bit));
                    }
                }
            }
            pos += len;
        }
        return types;
    }

    covers_type(type: number): boolean {
        return this.covered_types.indexOf(type) !== -1;
    }

    // matches_name reports whether qname equals owner in canonical-name
    // order (RFC 4034 §6.1). Owner is passed explicitly because the
    // handler does not retain its label independently of its parent RR.
    matches_name(owner: string, qname: string): boolean {
        return equal_canonical_names(owner, qname);
    }

    // covers_name reports whether qname falls strictly between owner and
    // next_domain in canonical-name order (RFC 4035 §5.4 "covers").
    // Equal to either endpoint returns false — matching denial is a
    // distinct concept.
    //
    // The "wrap" case where next_domain <= owner in canonical order is
    // recognised as the zone-trailing NSEC and treated specially: qname
    // is covered if it is greater than owner OR less than next_domain.
    covers_name(owner: string, qname: string): boolean {
        const cmp_owner = compare_canonical_names(qname, owner);
        const cmp_next = compare_canonical_names(qname, this.next_domain);
        if (cmp_owner === 0 || cmp_next === 0) return false;
        if (compare_canonical_names(this.next_domain, owner) <= 0) {
            // Wrap-around NSEC at the zone end.
            return cmp_owner > 0 || cmp_next < 0;
        }
        return cmp_owner > 0 && cmp_next < 0;
    }

    // proves_no_data reports whether the bitmap shape is consistent with
    // a NODATA proof for qtype: qtype is absent AND CNAME is absent
    // (because a CNAME would otherwise have produced an answer rather
    // than NODATA, RFC 4035 §5.4). It is false for NSEC and RRSIG: a name
    // with an NSEC has both, whatever the bitmap says, which is not to be
    // looked at for them (RFC 4035 §5.4; dnsdata-go UF-074).
    //
    // The caller must separately confirm this NSEC's owner equals qname
    // (matching denial) — that is what makes the absent qtype a
    // statement about qname rather than about a neighbour.
    proves_no_data(qtype: number): boolean {
        return qtype !== TYPE_NSEC && qtype !== TYPE_RRSIG && bitmap_proves_no_data(this, qtype);
    }

    // proves_no_ds reports whether the bitmap shape matches a signed
    // no-DS delegation: NS present, DS absent, SOA absent. The SOA
    // absence distinguishes a delegation point from a zone apex NSEC;
    // the NS presence guards against accepting an NSEC at a name the
    // parent never delegated. Callers must separately confirm
    // matching or covering denial for the child name.
    //
    // A CNAME is never at a delegation, and with one the bitmap denies no
    // type (RFC 6840 §4.3, RFC 5155 §8.6; dnsdata-go UF-072).
    proves_no_ds(): boolean {
        return bitmap_proves_no_ds(this);
    }

    // The next domain name keeps its case: RFC 6840 §5.1 takes NSEC off
    // the RFC 4034 §6.2 list, so the canonical form does not lowercase it
    // (dnsdata-go UPSTREAM_FEEDBACK.md UF-008).
    get_wire_body(builder: WireBuilder): void {
        const next_wire = domain_name2wire_preserve_case(this.next_domain);
        builder.append_uint16(next_wire.length + this.type_bitmap.length);
        builder.append_bytes(next_wire);
        builder.append_bytes(this.type_bitmap);
    }

    clone(): DNSRR_NSEC {
        return new DNSRR_NSEC(this._rr, this.source_value);
    }
}
