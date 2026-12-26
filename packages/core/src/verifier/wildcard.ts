// Wildcard-synthesised positive answer support.
// Ports dnsdata-go `verifier/wildcard.go`.

import { DNSSecZone } from '../dnssec/dnssec_zone';
import { DNSRR_NSEC3 } from '../dnssec/dnssec_rr';
import { StringToRRType } from '../types/dns_type_table';
import { label_count, last_n_labels } from '../dnssec/dnssec_util';
import { HopOutcome, WildcardInfo } from './result';
import {
    nsec_candidates,
    nsec3_candidates,
    verifies_in,
} from './negative';
import { ReasonCode, bogus_outcome } from './reason';

const TYPE_NSEC  = StringToRRType('NSEC');
const TYPE_NSEC3 = StringToRRType('NSEC3');

// WildcardCheck is the outcome of proven_wildcard: neither field for an
// rrset that was not synthesised, wildcard for one that was and is
// proven, bogus when the proof is missing.
export interface WildcardCheck {
    readonly wildcard?: WildcardInfo;
    readonly bogus?: HopOutcome;
}

// proven_wildcard checks the verified (owner, rrtype) rrset of z, the
// zone named zone_name, for wildcard synthesis, and proves the
// next-closer name absent when it was synthesised (RFC 4035 §5.3.4);
// without the proof the outcome is Bogus with WildcardProofMissing.
// The terminal answer and each alias hop go through it.
export function proven_wildcard(z: DNSSecZone, zone_name: string, owner: string, rrtype: number): WildcardCheck {
    const wc = detect_wildcard(z, owner, rrtype);
    if (!wc) return {};
    const proof = prove_qname_non_existence(z, zone_name, wc.nextCloser);
    if (!proof) {
        return {
            bogus: bogus_outcome(zone_name,
                `wildcard synthesis at ${wc.source} lacks non-existence proof for ${wc.nextCloser}`,
                ReasonCode.WildcardProofMissing),
        };
    }
    return { wildcard: { ...wc, proofReason: proof } };
}

// detect_wildcard reports whether the (qname, qtype) rrset in z was
// produced by wildcard expansion, by comparing the covering RRSIG's
// labels field with qname's label count (RFC 4034 §3.1.3, RFC 4035
// §5.3.2).
//
// Returns null when no synthesis is detectable. Returns a
// WildcardInfo (without proofReason — the caller fills that in after
// verifying the non-existence of the next-closer name) when synthesis
// is observed.
export function detect_wildcard(z: DNSSecZone, qname: string, qtype: number): Omit<WildcardInfo, 'proofReason'> | null {
    const sigs = z.find_rrsigs(qname, qtype);
    if (sigs.length === 0) return null;
    const q_labels = label_count(qname);
    for (const sig of sigs) {
        if (sig.labels >= q_labels) continue;
        const closest = last_n_labels(qname, sig.labels);
        const next_closer = last_n_labels(qname, sig.labels + 1);
        return {
            source: '*.' + closest,
            closestEncloser: closest,
            nextCloser: next_closer,
        };
    }
    return null;
}

// prove_qname_non_existence proves that nextCloser does not exist as
// a signed name in z. RFC 4035 §5.3.4 requires this proof to
// accompany any wildcard-synthesised positive answer; without it an
// attacker could replay the wildcard rrset for a name that actually
// has its own rrset.
//
// Two proof shapes are accepted, each signed under the keys of z, the
// zone named zone_name, by an RRSIG whose signer is zone_name:
//   - An NSEC whose range covers nextCloser.
//   - An NSEC3 whose range covers H(nextCloser).
//
// Returns a short, human-readable reason string on success, or null
// when no usable proof is present.
export function prove_qname_non_existence(z: DNSSecZone, zone_name: string, next_closer: string): string | null {
    // NSEC first.
    for (const c of nsec_candidates(z)) {
        if (!c.nsec.covers_name(c.owner, next_closer)) continue;
        if (!verifies_in(z, zone_name, c.owner, TYPE_NSEC)) continue;
        return `NSEC at ${c.owner} covers next-closer ${next_closer}`;
    }
    // NSEC3.
    for (const c of nsec3_candidates(z)) {
        let target: Uint8Array;
        try {
            target = DNSRR_NSEC3.compute_hash(next_closer, c.nsec3.hash_algorithm, c.nsec3.iterations, c.nsec3.salt);
        } catch { continue; }
        if (!c.nsec3.covers_hash(c.ownerHash, target)) continue;
        if (!verifies_in(z, zone_name, c.owner, TYPE_NSEC3)) continue;
        return `NSEC3 at ${c.owner} covers hash of next-closer ${next_closer}`;
    }
    return null;
}
