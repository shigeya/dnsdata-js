// What a Result says about a record comes from here: an RRSIG covers the
// RDATA octets, the owner name in canonical form and the original TTL, not
// the text and the TTL the record was received with.
// Ports dnsdata-go `verifier/signed.go`.

import { serial_sub, unix_seconds } from '../dnssec/clock';
import { DNSSecZone } from '../dnssec/dnssec_zone';
import { RRSig } from '../dnssec/rrsig';
import { StringToRRType } from '../types/dns_type_table';
import { ascii_lower, canonical_name } from '../wire/canonical_name';
import { canonical_rdata } from '../wire/canonical_rdata';
import { WireBuilder } from '../wire/dns_wire_util';
import { format_generic_rdata, rdata_to_string } from '../wire/rdata_decoder';
import { ResourceRecord } from '../zone/dns_zone';
import type { Verifier } from './verifier';

// Octets of RDLENGTH in front of the RDATA written by get_wire_body.
const RDLENGTH_OCTETS = 2;

// The types whose value keeps the letter case received: case has a meaning
// in none of the fields next to their names.
const NAME_TYPES: ReadonlySet<number> = new Set(
    ['NS', 'CNAME', 'PTR', 'DNAME', 'MX', 'SOA', 'SRV', 'NSEC'].map((t) => StringToRRType(t)));

// signed_rdata returns the RDATA octets of rr, a record of z, that an RRSIG
// over it is checked against. Throws when the value does not encode.
export function signed_rdata(z: DNSSecZone, rr: ResourceRecord): Uint8Array {
    const builder = new WireBuilder();
    rr.get_wire_body(builder, z.get_registry());
    return canonical_rdata(rr.type, builder.build().subarray(RDLENGTH_OCTETS));
}

// signed_value returns the presentation form of rdata, the signed_rdata of
// rr. A value with extra text after the data can encode to the same
// octets. (One with a number its field cannot hold does not encode.)
export function signed_value(rr: ResourceRecord, rdata: Uint8Array): string {
    const text = presentation(rr.type, rdata);
    return NAME_TYPES.has(rr.type) ? spelled_as(text, rr.value) : text;
}

function presentation(rrtype: number, rdata: Uint8Array): string {
    try {
        return rdata_to_string(rdata, rrtype, rdata, 0);
    } catch {
        return format_generic_rdata(rdata);
    }
}

// signed_name returns the name received as name, in an owner or a signer
// field.
export function signed_name(name: string): string {
    return spelled_as(canonical_name(name), name);
}

// spelled_as returns received if it is signed but for the case of ASCII
// letters, which the canonical form of a name does not keep, and signed
// otherwise.
function spelled_as(signed: string, received: string): string {
    return ascii_lower(received) === ascii_lower(signed) ? received : signed;
}

// signed_ttl returns ttl, as received, or the longest time one of sigs, the
// verified ones over the record, lets it be used if that is shorter: the TTL
// it was received with itself (dnsdata-go UF-071), its original TTL, and no
// longer than until it expires (RFC 4035 §5.3.3).
export function signed_ttl(v: Verifier, ttl: number, sigs: readonly RRSig[]): number {
    const now = unix_seconds(v.now);
    const usable = sigs.map((sig) => Math.min(sig.ttl, sig.original_ttl, serial_sub(sig.expire, now)));
    return Math.min(ttl, Math.max(0, ...usable));
}
