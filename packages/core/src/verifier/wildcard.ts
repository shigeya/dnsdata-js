// Wildcard-synthesised positive answer support.
// Ports dnsdata-go `verifier/wildcard.go`.

import { DNSSecZone } from '../dnssec/dnssec_zone';
import { StringToRRType } from '../types/dns_type_table';
import { last_n_labels, rrsig_labels, wildcard_at } from '../dnssec/dnssec_util';
import { HopOutcome, Result, SigCheck, WildcardInfo } from './result';
import { covering_nsec3 } from './leaf_negative';
import {
    Denial,
    nsec_candidates,
    nsec_covers,
    nsec_shows_empty_non_terminal,
    opt_out_outcome,
    opt_out_span,
} from './negative';
import { ReasonCode, bogus_outcome } from './reason';
import { SigChecker } from './sig_checks';
import { add_zone_sigs } from './sigcheck';
import { Verdict } from './verdict';
import { type Verifier } from './verifier';
import { Work, work_of } from './work';

const TYPE_NSEC = StringToRRType('NSEC');

// WildcardCheck is the outcome of proven_wildcard: neither field for an
// rrset that was not synthesised, wildcard for one that was and is
// proven, failed (the outcome of the hop) otherwise.
export interface WildcardCheck {
    readonly wildcard?: WildcardInfo;
    readonly failed?: HopOutcome;
}

// proven_wildcard checks the verified (owner, rrtype) rrset of z, the
// zone named zone_name, for wildcard synthesis, and proves the
// next-closer name absent when it was synthesised (RFC 4035 §5.3.4);
// without the proof the outcome is Bogus with WildcardProofMissing, and
// Insecure with OptOut when the name is in an Opt-Out span (RFC 5155
// §9.2). The terminal answer and each alias hop go through it.
//
// sigs, the checks made of the rrset, go to the zone's step of
// result.chain, except when the outcome is Insecure: as at a delegation,
// the chain ends above the data that was not authenticated.
export function proven_wildcard(v: Verifier, z: DNSSecZone, zone_name: string, owner: string, rrtype: number,
                                sigs: readonly SigCheck[], result: Result): WildcardCheck {
    const check = check_wildcard(z, zone_name, owner, rrtype, work_of(result));
    if (check.failed?.verdict !== Verdict.Insecure) add_zone_sigs(v, result, zone_name, sigs);
    return check;
}

// check_wildcard is proven_wildcard without the steps of the chain. The DS
// rrset of a delegation goes through it too.
export function check_wildcard(z: DNSSecZone, zone_name: string, owner: string, rrtype: number,
                               work: Work): WildcardCheck {
    const wc = detect_wildcard(z, owner, rrtype, zone_name, work.sigs);
    if (!wc) return {};
    const proof = prove_qname_non_existence(z, zone_name, wc.nextCloser, work);
    if (proof?.span) return { failed: opt_out_outcome(proof.span) };
    if (!proof) {
        return {
            failed: bogus_outcome(zone_name,
                `wildcard synthesis at ${wc.source} lacks non-existence proof for ${wc.nextCloser}`,
                ReasonCode.WildcardProofMissing),
        };
    }
    return { wildcard: { ...wc, proofReason: proof.reason } };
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
                                signer?: string,
                                sigs: SigChecker = new SigChecker()): Omit<WildcardInfo, 'proofReason'> | null {
    const verified = sigs.verified(z, signer, qname, qtype);
    if (verified.length === 0) return null;
    const labels = Math.max(...verified.map((sig) => sig.labels));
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
//     has an NSEC3 of its own (RFC 5155 §7.1). With the Opt-Out flag it
//     does not rule out an unsigned delegation there, and span is set.
//
// Returns the proof with a short, human-readable reason, or null when no
// usable proof is present.
export function prove_qname_non_existence(z: DNSSecZone, zone_name: string, next_closer: string,
                                          work: Work = new Work()): Denial | null {
    // NSEC first.
    for (const c of nsec_candidates(z)) {
        if (!nsec_covers(c, zone_name, next_closer)) continue;
        if (nsec_shows_empty_non_terminal(c, next_closer)) continue;
        if (!work.sigs.verifies_in(z, zone_name, c.owner, TYPE_NSEC)) continue;
        return { reason: `NSEC at ${c.owner} covers next-closer ${next_closer}` };
    }
    // NSEC3.
    const cover = covering_nsec3(z, zone_name, work.hashes.nsec3s_of(z, zone_name), next_closer, work);
    if (!cover) return null;
    return {
        reason: `NSEC3 at ${cover.owner} covers hash of next-closer ${next_closer}`,
        span: opt_out_span(cover, next_closer),
    };
}
