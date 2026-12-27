// The SOA behind a secure negative answer.
// Ports dnsdata-go `verifier/negative_soa.go` (UP-025).

import { DNSSecZone } from '../dnssec/dnssec_zone';
import { StringToRRType } from '../types/dns_type_table';
import { ResourceRecord } from '../zone/dns_zone';
import type { NegativeSOA } from './result';
import type { SigChecker } from './sig_checks';
import { signed_rdata, signed_ttl } from './signed';
import type { Verifier } from './verifier';

const TYPE_SOA = StringToRRType('SOA');

// The size of MINIMUM, the last field of SOA RDATA (RFC 1035 §3.3.13).
const SOA_MINIMUM_OCTETS = 4;

// negative_soa returns the SOA at the apex of zoneName in z, as the
// authority section of a negative answer carries it (RFC 4035 §3.1.3),
// when its signature verifies under the zone's keys. It returns
// undefined when there is no SOA, its RDATA does not parse, or no RRSIG
// over it verifies (including when the check cannot be carried out):
// the SOA is not part of the denial proof (RFC 4035 §5.4), so its
// absence leaves the verdict as it is.
export function negative_soa(v: Verifier, z: DNSSecZone, zoneName: string, sigs: SigChecker): NegativeSOA | undefined {
    const rrset = z.find_rrset(zoneName, TYPE_SOA);
    if (rrset.length === 0) return undefined;
    const minimum = soa_minimum(z, rrset[0]);
    if (minimum === undefined) return undefined;
    if (!sigs.verifies_in(z, zoneName, zoneName, TYPE_SOA)) return undefined;
    const ttl = signed_ttl(v, min_ttl(rrset), sigs.verified(z, zoneName, zoneName, TYPE_SOA));
    return { zone: zoneName, ttl, minimum, negativeTtl: Math.min(ttl, minimum) };
}

// soa_minimum reads the MINIMUM field out of the RDATA of soa, a record of
// z.
function soa_minimum(z: DNSSecZone, soa: ResourceRecord): number | undefined {
    let rdata: Uint8Array;
    try {
        rdata = signed_rdata(z, soa);
    } catch {
        return undefined;
    }
    if (rdata.length < SOA_MINIMUM_OCTETS) return undefined;
    const field = rdata.subarray(rdata.length - SOA_MINIMUM_OCTETS);
    return new DataView(field.buffer, field.byteOffset, field.byteLength).getUint32(0);
}

// min_ttl is the smallest TTL in rrset, which must not be empty. The
// records of one RRset share a TTL (RFC 2181 §5.2); taking the smallest
// keeps a mismatched set from overstating it.
export function min_ttl(rrset: ReadonlyArray<{ ttl: number }>): number {
    return rrset.reduce((ttl, rr) => Math.min(ttl, rr.ttl), rrset[0].ttl);
}
