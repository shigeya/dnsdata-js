// The SOA behind a secure negative answer.
// Ports dnsdata-go `verifier/negative_soa.go` (UP-025).

import { DNSSecZone } from '../dnssec/dnssec_zone';
import { StringToRRType } from '../types/dns_type_table';
import { verifies_in } from './negative';
import type { NegativeSOA } from './result';

const TYPE_SOA = StringToRRType('SOA');

// Index of MINIMUM among the seven SOA RDATA fields in presentation
// form (MNAME RNAME SERIAL REFRESH RETRY EXPIRE MINIMUM; RFC 1035
// §3.3.13), and the number of fields.
const SOA_MINIMUM_FIELD = 6;
const SOA_FIELD_COUNT = 7;
const UINT32_MAX = 0xffffffff;

// negative_soa returns the SOA at the apex of zoneName in z, as the
// authority section of a negative answer carries it (RFC 4035 §3.1.3),
// when its signature verifies under the zone's keys. It returns
// undefined when there is no SOA, its RDATA does not parse, or no RRSIG
// over it verifies (including when the check cannot be carried out):
// the SOA is not part of the denial proof (RFC 4035 §5.4), so its
// absence leaves the verdict as it is.
export function negative_soa(z: DNSSecZone, zoneName: string): NegativeSOA | undefined {
    const rrset = z.find_rrset(zoneName, TYPE_SOA);
    if (rrset.length === 0) return undefined;
    const minimum = soa_minimum(rrset[0].value);
    if (minimum === undefined) return undefined;
    if (!verifies_in(z, zoneName, zoneName, TYPE_SOA)) return undefined;
    const ttl = min_ttl(rrset);
    return { zone: zoneName, ttl, minimum, negativeTtl: Math.min(ttl, minimum) };
}

// soa_minimum parses the MINIMUM field out of SOA RDATA in presentation
// form.
function soa_minimum(value: string): number | undefined {
    const fields = value.trim().split(/\s+/);
    if (fields.length < SOA_FIELD_COUNT) return undefined;
    const field = fields[SOA_MINIMUM_FIELD];
    if (!/^\d+$/.test(field)) return undefined;
    const n = Number(field);
    return n <= UINT32_MAX ? n : undefined;
}

// min_ttl is the smallest TTL in rrset, which must not be empty. The
// records of one RRset share a TTL (RFC 2181 §5.2); taking the smallest
// keeps a mismatched set from overstating it.
export function min_ttl(rrset: ReadonlyArray<{ ttl: number }>): number {
    return rrset.reduce((ttl, rr) => Math.min(ttl, rr.ttl), rrset[0].ttl);
}
