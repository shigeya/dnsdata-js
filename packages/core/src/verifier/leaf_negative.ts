// NODATA and NXDOMAIN proof primitives + name-handling helpers.
// Ports dnsdata-go `verifier/leaf_negative.go`.

import { DNSSecZone } from '../dnssec/dnssec_zone';
import { StringToRRType } from '../types/dns_type_table';
import { equal_canonical_names, label_count, wildcard_at } from '../dnssec/dnssec_util';
import { canonical_labels } from '../wire/canonical_name';
import {
    Denial,
    NsecCandidate,
    Nsec3Candidate,
    OptOutSpan,
    nsec_candidates,
    encloses_names,
    nsec_covers,
    nsec_denies_type,
    nsec_shows_empty_non_terminal,
    nsec3_denies_type,
    opt_out_span,
} from './negative';
import { Nsec3Set } from './nsec3_hashes';
import { qtype_mnemonic } from './verifier';
import { Work } from './work';

const TYPE_NSEC  = StringToRRType('NSEC');
const TYPE_NSEC3 = StringToRRType('NSEC3');

// prove_no_data_with_nsec accepts three NODATA shapes: a matching NSEC
// without qtype; an empty non-terminal (a covering NSEC whose next name
// is below qname); and wildcard NODATA (RFC 4035 §3.1.3.4: qname is
// covered, and the NSEC matching *.<closest encloser> lacks qtype, or an
// NSEC shows that wildcard to be an empty non-terminal itself). For a
// QTYPE or Meta-TYPE, which no bitmap lists, only the proofs that there are
// no records at all count (nsec_denies_type).
export function prove_no_data_with_nsec(z: DNSSecZone, zone_name: string, qname: string, qtype: number,
                                        work: Work = new Work()): string | null {
    const cands = nsec_candidates(z);
    const match = find_nsec(z, zone_name, cands, work,
        c => nsec_denies_type(c, zone_name, qname, qtype));
    if (match) {
        return `NSEC at ${match.owner} asserts qname exists without ${qtype_mnemonic(qtype)}`;
    }

    const covering = find_nsec(z, zone_name, cands, work,c => nsec_covers(c, zone_name, qname));
    if (!covering) return null;
    if (nsec_shows_empty_non_terminal(covering, qname)) {
        return `NSEC at ${covering.owner} covers empty non-terminal ${qname} (next name ${covering.nsec.next_domain} is below it)`;
    }

    const ce = closest_encloser_nsec(qname, covering.owner, covering.nsec.next_domain);
    if (ce === '') return null;
    const wildcard = wildcard_at(ce);
    const wc = find_nsec(z, zone_name, cands, work,
        c => nsec_denies_type(c, zone_name, wildcard, qtype) ||
            (nsec_covers(c, zone_name, wildcard) && nsec_shows_empty_non_terminal(c, wildcard)));
    if (!wc) return null;
    return `NSEC at ${covering.owner} covers ${qname}, NSEC at ${wc.owner} asserts wildcard ${wildcard} exists without ${qtype_mnemonic(qtype)}`;
}

// prove_no_data_with_nsec3 accepts a matching NSEC3 without qtype (an
// empty non-terminal has its own NSEC3, so this covers it too) and
// wildcard NODATA (RFC 5155 §8.7: closest-encloser proof plus an NSEC3
// matching *.<ce> without qtype).
export function prove_no_data_with_nsec3(z: DNSSecZone, zone_name: string, qname: string, qtype: number,
                                         work: Work = new Work()): Denial | null {
    const nsec3s = work.hashes.nsec3s_of(z, zone_name);
    for (const c of nsec3s.matching(qname)) {
        if (!nsec3_denies_type(c, zone_name, qname, qtype) || !work.sigs.verifies_in(z, zone_name, c.owner, TYPE_NSEC3)) continue;
        return { reason: `NSEC3 at ${c.owner} asserts qname exists without ${qtype_mnemonic(qtype)}` };
    }

    const proof = closest_encloser_proof_nsec3(z, zone_name, nsec3s, qname, work);
    if (!proof) return null;
    const wildcard = wildcard_at(proof.ce);
    for (const c of nsec3s.matching(wildcard)) {
        if (!nsec3_denies_type(c, zone_name, wildcard, qtype) || !work.sigs.verifies_in(z, zone_name, c.owner, TYPE_NSEC3)) continue;
        return {
            reason: `${describe_ce_proof(proof)}; NSEC3 at ${c.owner} asserts wildcard ${wildcard} exists without ${qtype_mnemonic(qtype)}`,
            span: proof.span,
        };
    }
    return null;
}

// prove_nx_domain_with_nsec needs a covering NSEC for qname AND a
// covering NSEC for *.<closestEncloser>. The closest encloser is
// derived from the covering NSEC and qname: the longest ancestor of
// qname that is also an ancestor of the NSEC's owner or next_domain.
//
// A covering NSEC whose next name is below qname, or below the wildcard,
// proves that name to be an empty non-terminal, and an NSEC matching the
// wildcard proves the wildcard exists; none of them is NXDOMAIN.
export function prove_nx_domain_with_nsec(z: DNSSecZone, zone_name: string, qname: string,
                                          work: Work = new Work()): string | null {
    const cands = nsec_candidates(z);

    const covering = find_nsec(z, zone_name, cands, work,c => nsec_covers(c, zone_name, qname));
    if (!covering || nsec_shows_empty_non_terminal(covering, qname)) return null;

    // Both endpoints of the covering NSEC exist as zone names, so any
    // common ancestor with qname must also exist in the zone.
    const ce = closest_encloser_nsec(qname, covering.owner, covering.nsec.next_domain);
    if (ce === '' || equal_canonical_names(ce, qname)) return null;
    const wildcard = wildcard_at(ce);

    const denial = find_nsec(z, zone_name, cands, work,
        c => nsec_covers(c, zone_name, wildcard) && !nsec_shows_empty_non_terminal(c, wildcard));
    if (!denial) return null;
    return `NSEC at ${covering.owner} covers ${qname}, NSEC at ${denial.owner} denies wildcard ${wildcard}`;
}

// prove_nx_domain_with_nsec3 implements the three-NSEC3 closest-
// encloser proof of RFC 5155 §8.4: closest-encloser match, next-closer
// cover, and wildcard cover.
export function prove_nx_domain_with_nsec3(z: DNSSecZone, zone_name: string, qname: string,
                                           work: Work = new Work()): Denial | null {
    const nsec3s = work.hashes.nsec3s_of(z, zone_name);
    const proof = closest_encloser_proof_nsec3(z, zone_name, nsec3s, qname, work);
    if (!proof) return null;

    // wildcard: "*." + ce, must be covered by some NSEC3.
    const wildcard = wildcard_at(proof.ce);
    const denial = covering_nsec3(z, zone_name, nsec3s, wildcard, work);
    if (!denial) return null;
    return { reason: `${describe_ce_proof(proof)}; ${denial.owner} covers wildcard ${wildcard}`, span: proof.span };
}

// find_nsec returns the first candidate that satisfies pred and whose
// signature verifies under the keys of z, the zone named zone_name, or
// null.
function find_nsec(z: DNSSecZone, zone_name: string, cands: NsecCandidate[], work: Work,
                   pred: (c: NsecCandidate) => boolean): NsecCandidate | null {
    for (const c of cands) {
        if (pred(c) && work.sigs.verifies_in(z, zone_name, c.owner, TYPE_NSEC)) return c;
    }
    return null;
}

// Nsec3CEProof is a verified RFC 5155 §8.3 closest-encloser proof.
interface Nsec3CEProof {
    ce: string;       // closest encloser
    ceOwner: string;  // the NSEC3 matching it
    nc: string;       // next closer name
    ncOwner: string;  // the NSEC3 covering it
    span?: OptOutSpan; // set when that NSEC3 has the Opt-Out flag
}

function describe_ce_proof(p: Nsec3CEProof): string {
    return `NSEC3 at ${p.ceOwner} matches closest encloser ${p.ce}; ${p.ncOwner} covers next-closer ${p.nc}`;
}

// closest_encloser_proof_nsec3 finds the closest encloser of qname (the
// longest proper ancestor with a matching NSEC3) and an NSEC3 covering
// the next closer name. Returns null when qname itself matches (not a
// non-existence case), when any NSEC3 of the closest encloser says that it is
// a delegation point or a DNAME owner (encloses_names), or when either half of the proof is
// missing.
export function closest_encloser_proof_nsec3(z: DNSSecZone, zone_name: string, nsec3s: Nsec3Set,
                                             qname: string, work: Work): Nsec3CEProof | null {
    for (const a of ancestors_of(qname)) {
        let ceOwner = '';
        for (const c of nsec3s.matching(a)) {
            if (!work.sigs.verifies_in(z, zone_name, c.owner, TYPE_NSEC3)) continue;
            if (!encloses_names(c.nsec3)) return null;
            ceOwner = ceOwner || c.owner;
        }
        if (ceOwner === '') continue;
        if (equal_canonical_names(a, qname)) return null;
        const nc = next_closer_name(qname, a);
        if (nc === '') return null;
        const cover = covering_nsec3(z, zone_name, nsec3s, nc, work);
        if (!cover) return null;
        return { ce: a, ceOwner, nc, ncOwner: cover.owner, span: opt_out_span(cover, nc) };
    }
    return null;
}

// is_strict_subdomain reports whether name is below (not equal to)
// parent.
export function is_strict_subdomain(name: string, parent: string): boolean {
    if (canon_labels_trim(name).length <= canon_labels_trim(parent).length) return false;
    return equal_canonical_names(longest_common_ancestor(name, parent), parent);
}

// find_covering_nsec3 returns the NSEC3 in cands that has a range covering
// H(target) and verifies under the keys of z, the zone named zone_name, or
// null. One without the Opt-Out flag, which proves target absent, goes
// before one with it.
export function find_covering_nsec3(z: DNSSecZone, zone_name: string, cands: Nsec3Candidate[],
                                    target: string): Nsec3Candidate | null {
    const work = new Work();
    return covering_nsec3(z, zone_name, new Nsec3Set(cands, work.hashes), target, work);
}

// covering_nsec3 is find_covering_nsec3 over nsec3s, within the limits of
// the validate() call.
export function covering_nsec3(z: DNSSecZone, zone_name: string, nsec3s: Nsec3Set,
                               target: string, work: Work): Nsec3Candidate | null {
    let opt_out: Nsec3Candidate | null = null;
    for (const c of nsec3s.covering(target)) {
        if (!work.sigs.verifies_in(z, zone_name, c.owner, TYPE_NSEC3)) continue;
        if (!c.nsec3.has_opt_out()) return c;
        opt_out ??= c;
    }
    return opt_out;
}

// closest_encloser_nsec returns the longest name that is a suffix of
// qname AND a suffix of at least one of {owner, next}. Returns "" if
// no common ancestor exists: names share at least the root, which is the
// closest encloser of a name whose top label does not exist.
export function closest_encloser_nsec(qname: string, owner: string, next: string): string {
    const by_owner = longest_common_ancestor(qname, owner);
    const by_next = longest_common_ancestor(qname, next);
    return label_count(by_next) > label_count(by_owner) ? by_next : by_owner;
}

// ancestors_of returns qname's ancestors in canonical descending order:
// longest (qname itself) first, root last. Each entry carries the
// trailing dot.
export function ancestors_of(qname: string): string[] {
    const labels = canon_labels_trim(qname);
    const out: string[] = [];
    for (let i = 0; i < labels.length; i++) {
        out.push(labels.slice(i).join('.') + '.');
    }
    out.push('.');
    return out;
}

// next_closer_name returns the ancestor of qname that is one label
// longer than ce. Returns "" if ce is not actually an ancestor of
// qname or already equals qname.
export function next_closer_name(qname: string, ce: string): string {
    const ancs = ancestors_of(qname);
    for (let i = 0; i < ancs.length; i++) {
        if (equal_canonical_names(ancs[i], ce)) {
            if (i === 0) return '';
            return ancs[i - 1];
        }
    }
    return '';
}

// longest_common_ancestor returns the longest name that is a suffix of
// both a and b in canonical form. The root "." is the lower bound and
// is returned when no labels match.
export function longest_common_ancestor(a: string, b: string): string {
    const la = canon_labels_trim(a);
    const lb = canon_labels_trim(b);
    let matched = 0;
    for (let i = 0; i < la.length && i < lb.length; i++) {
        const ai = la[la.length - 1 - i];
        const bi = lb[lb.length - 1 - i];
        if (ai !== bi) break;
        matched++;
    }
    if (matched === 0) return '.';
    return la.slice(la.length - matched).join('.') + '.';
}

export function canon_labels_trim(name: string): string[] {
    return canonical_labels(name);
}

// prove_no_data attempts to prove from z that no rrset of qtype is
// present at qname although the answer is not NXDOMAIN: qname exists
// without qtype (RFC 4035 §5.4, RFC 5155 §8.5), qname is an empty
// non-terminal, or wildcard NODATA (RFC 4035 §3.1.3.4, RFC 5155 §8.7).
// Every record used must verify under the keys of z, the zone named
// zone_name, by an RRSIG whose signer is zone_name
// (SigChecker.verifies_in).
export function prove_no_data(z: DNSSecZone, zone_name: string, qname: string, qtype: number,
                              work: Work = new Work()): Denial | null {
    const nsec = prove_no_data_with_nsec(z, zone_name, qname, qtype, work);
    if (nsec) return { reason: nsec };
    return prove_no_data_with_nsec3(z, zone_name, qname, qtype, work);
}

// prove_nx_domain attempts to prove from z that qname does not exist
// as any rrset (RFC 4035 §5.4 NSEC; RFC 5155 §8.4 NSEC3 three-record
// closest-encloser proof). Both proof shapes also require a wildcard
// non-existence component — otherwise a zone with a wildcard could
// lie about NXDOMAIN by suppressing the wildcard answer. The records must
// verify as in prove_no_data.
export function prove_nx_domain(z: DNSSecZone, zone_name: string, qname: string,
                                work: Work = new Work()): Denial | null {
    const nsec = prove_nx_domain_with_nsec(z, zone_name, qname, work);
    if (nsec) return { reason: nsec };
    return prove_nx_domain_with_nsec3(z, zone_name, qname, work);
}
