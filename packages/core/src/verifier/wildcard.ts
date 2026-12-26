// Wildcard-synthesised positive answer support.
// Ports dnsdata-go `verifier/wildcard.go`.

import { DNSSecZone, KeyVerifyMode } from '../dnssec/dnssec_zone';
import { DNSRR_NSEC3 } from '../dnssec/dnssec_rr';
import { SigStatus } from '../dnssec/sigcheck';
import { StringToRRType } from '../types/dns_type_table';
import { last_n_labels, rrsig_labels, wildcard_at } from '../dnssec/dnssec_util';
import { HopOutcome, WildcardInfo } from './result';
import { is_strict_subdomain } from './leaf_negative';
import {
    nsec_candidates,
    nsec_covers,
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
    const wc = detect_wildcard(z, owner, rrtype, zone_name);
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

// detect_wildcard reports whether the verified (qname, qtype) rrset of z
// was produced by wildcard expansion, by comparing the labels field of
// its RRSIGs with the one of an RRSIG made at qname itself (rrsig_labels,
// RFC 4035 §5.3.2). Only the RRSIGs that verify (by signer, when given)
// are used: the labels field of any other is not authenticated.
//
// Of several, the largest labels field decides. One equal to that of
// qname signs the rrset at qname itself; otherwise a wildcard with
// more labels exists only below a name that rules out one with fewer.
//
// Returns null when no synthesis is detectable. Returns a
// WildcardInfo (without proofReason — the caller fills that in after
// verifying the non-existence of the next-closer name) when synthesis
// is observed.
export function detect_wildcard(z: DNSSecZone, qname: string, qtype: number,
                                signer?: string): Omit<WildcardInfo, 'proofReason'> | null {
    const verified = z.check_rrset(qname, qtype, KeyVerifyMode.None, signer)
        .filter((r) => r.status === SigStatus.Verified)
        .map((r) => r.rrsig.labels);
    if (verified.length === 0) return null;
    const labels = Math.max(...verified);
    if (labels >= rrsig_labels(qname)) return null;
    const closest = last_n_labels(qname, labels);
    return {
        source: wildcard_at(closest),
        closestEncloser: closest,
        nextCloser: last_n_labels(qname, labels + 1),
    };
}

// prove_qname_non_existence proves that nextCloser does not exist as
// a signed name in z. RFC 4035 §5.3.4 requires this proof to
// accompany any wildcard-synthesised positive answer; without it an
// attacker could replay the wildcard rrset for a name that actually
// has its own rrset.
//
// Two proof shapes are accepted, each signed under the keys of z, the
// zone named zone_name, by an RRSIG whose signer is zone_name:
//   - An NSEC whose range covers nextCloser and whose next name is not
//     below it: one that is shows nextCloser to be an empty non-terminal,
//     a name that exists (RFC 4592 §2.2.2).
//   - An NSEC3 whose range covers H(nextCloser); an empty non-terminal
//     has an NSEC3 of its own (RFC 5155 §7.1).
//
// Returns a short, human-readable reason string on success, or null
// when no usable proof is present.
export function prove_qname_non_existence(z: DNSSecZone, zone_name: string, next_closer: string): string | null {
    // NSEC first.
    for (const c of nsec_candidates(z)) {
        if (!nsec_covers(c, zone_name, next_closer)) continue;
        if (is_strict_subdomain(c.nsec.next_domain, next_closer)) continue;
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
