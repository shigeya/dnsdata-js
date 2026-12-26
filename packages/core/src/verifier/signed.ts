// What a Result says about a record comes from here: an RRSIG covers the
// RDATA octets, the owner name in canonical form and the original TTL, not
// the text and the TTL the record was received with.
// Ports dnsdata-go `verifier/signed.go`.

import { DNSSecZone, KeyVerifyMode } from '../dnssec/dnssec_zone';
import { RRSig } from '../dnssec/rrsig';
import { SigStatus } from '../dnssec/sigcheck';
import { StringToRRType } from '../types/dns_type_table';
import { ascii_lower, canonical_name } from '../wire/canonical_name';
import { WireBuilder } from '../wire/dns_wire_util';
import { format_generic_rdata, rdata_to_string } from '../wire/rdata_decoder';
import { ResourceRecord } from '../zone/dns_zone';
import type { Verifier } from './verifier';

// Octets of RDLENGTH in front of the RDATA written by get_wire_body.
const RDLENGTH_OCTETS = 2;
const MILLISECONDS_PER_SECOND = 1000;

// The types whose value keeps the letter case received: case has a meaning
// in none of the fields next to their names.
const NAME_TYPES: ReadonlySet<number> = new Set(
    ['NS', 'CNAME', 'PTR', 'DNAME', 'MX', 'SOA', 'SRV', 'NSEC'].map((t) => StringToRRType(t)));

// signed_rdata returns the RDATA octets of rr, a record of z, that an RRSIG
// over it is checked against. Throws when the value does not encode.
export function signed_rdata(z: DNSSecZone, rr: ResourceRecord): Uint8Array {
    const builder = new WireBuilder();
    rr.get_wire_body(builder, z.get_registry());
    return builder.build().subarray(RDLENGTH_OCTETS);
}

// signed_value returns the presentation form of rdata, the signed_rdata of
// rr. A value with other text in it, or with a number its field cannot
// hold, can encode to the same octets.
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

// verified_sigs returns the RRSIGs over the (owner, rrtype) RRset of z, the
// zone named zone_name, that zone_name made and that verify.
export function verified_sigs(z: DNSSecZone, zone_name: string, owner: string, rrtype: number): RRSig[] {
    return z.find_rrsigs(owner, rrtype, zone_name)
        .filter((sig) => z.check_rrsig(owner, rrtype, sig, KeyVerifyMode.None).status === SigStatus.Verified);
}

// signed_ttl returns ttl, as received, or the longest time one of sigs, the
// verified_sigs of the record, lets it be used if that is shorter: its
// original TTL, and no longer than until it expires (RFC 4035 §5.3.3). The
// original TTL is the 32 bits signed, whatever number was received.
export function signed_ttl(v: Verifier, ttl: number, sigs: readonly RRSig[]): number {
    const now = Math.floor(v.now().getTime() / MILLISECONDS_PER_SECOND);
    const usable = sigs.map((sig) => Math.min(sig.original_ttl >>> 0, sig.expire - now));
    return Math.min(ttl, Math.max(0, ...usable));
}
