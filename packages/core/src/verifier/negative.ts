// NSEC / NSEC3 candidate collection + no-DS proof primitives.
// Ports dnsdata-go `verifier/negative.go`.

import { DNSSecZone } from '../dnssec/dnssec_zone';
import { DNSRR_NSEC, DNSRR_NSEC3, owner_hash_from_name } from '../dnssec/dnssec_rr';
import { StringToRRType } from '../types/dns_type_table';
import { canonical_labels, canonical_name } from '../wire/canonical_name';
import { compare_uint8arrays } from '../wire/dns_wire_util';
import type { ResourceRecord } from '../zone/dns_zone';
import { equal_canonical_names, label_count } from '../dnssec/dnssec_util';
import { closest_encloser_proof_nsec3, is_strict_subdomain } from './leaf_negative';
import { NSEC3_HASH_SHA1, type Nsec3Set } from './nsec3_hashes';
import { ReasonCode } from './reason';
import { HopOutcome } from './result';
import { signed_rdata } from './signed';
import { Verdict } from './verdict';
import { Work } from './work';

const TYPE_NS    = StringToRRType('NS');
const TYPE_SOA   = StringToRRType('SOA');
const TYPE_DNAME = StringToRRType('DNAME');
const TYPE_DS    = StringToRRType('DS');
const TYPE_NSEC  = StringToRRType('NSEC');
const TYPE_NSEC3 = StringToRRType('NSEC3');

// The largest NSEC3 Flags value defined: Opt-Out alone.
const MAX_NSEC3_FLAGS = 1;

// The largest Iterations value of an NSEC3 that is used in a proof. Each
// hash of a name costs that many rounds, and names are hashed before a
// signature is checked, so a response must not choose it freely (RFC 9276
// §3.2; zones should use 0, §3.1). How many hashes are computed is limited
// by Nsec3Hashes.
const MAX_NSEC3_ITERATIONS = 50;

// The range of QTYPEs and Meta-TYPEs (RFC 6895 §3.1).
const FIRST_META_TYPE = 128;
const LAST_META_TYPE = 255;

const compare_text = (a: string, b: string): number => (a < b ? -1 : Number(a > b));

// denial_records returns the records of rrtype in z, by owner name and
// RDATA. Which of several records a proof takes, where a zone has signed ones
// that contradict each other, must not depend on the order they came in
// (dnsdata-go UF-073).
function denial_records(z: DNSSecZone, rrtype: number): ResourceRecord[] {
    return z.all_records()
        .filter((rr) => rr.type === rrtype)
        .flatMap((rr) => {
            try {
                return [{ rr, owner: canonical_name(rr.label), rdata: signed_rdata(z, rr) }];
            } catch {
                return []; // no signature over it verifies
            }
        })
        .sort((a, b) => compare_text(a.owner, b.owner) || compare_uint8arrays(a.rdata, b.rdata)
            || compare_text(a.rr.label, b.rr.label))
        .map(({ rr }) => rr);
}

// nsec_candidates pairs each NSEC handler in z with its owner name so
// canonical comparisons stay as plain string ops, in the order of
// denial_records.
export interface NsecCandidate {
    owner: string;
    nsec:  DNSRR_NSEC;
}

export function nsec_candidates(z: DNSSecZone): NsecCandidate[] {
    const out: NsecCandidate[] = [];
    for (const rr of denial_records(z, TYPE_NSEC)) {
        const h = z.handler(rr);
        if (h instanceof DNSRR_NSEC) {
            out.push({ owner: rr.label, nsec: h });
        }
    }
    return out;
}

// The size of a SHA-1 hash, and that of the label it is written as in
// base32hex (RFC 5155 §1.3).
const NSEC3_HASH_OCTETS = 20;
const NSEC3_HASH_LETTERS = 32;

// nsec3_owner_hash returns the hash that the first label of owner is, the
// owner of an NSEC3 of the zone named zone_name: one label, of a whole hash,
// below the apex (RFC 5155 §3, §8.3). It is null for any other name. Without
// zone_name only the label is looked at.
function nsec3_owner_hash(owner: string, zone_name: string | undefined): Uint8Array | null {
    const labels = canonical_labels(owner);
    if (labels.length === 0 || labels[0].length !== NSEC3_HASH_LETTERS) return null;
    if (zone_name !== undefined && labels.slice(1).join('.') !== canonical_labels(zone_name).join('.')) return null;
    try {
        const hash = owner_hash_from_name(owner);
        return hash.length === NSEC3_HASH_OCTETS ? hash : null;
    } catch {
        return null; // not base32hex
    }
}

// nsec3_candidates pairs each NSEC3 handler in z, an answer of the zone named
// zone_name, with its owner name and pre-decoded owner-hash bytes, in the
// order of denial_records. Records whose owner is not that of an NSEC3 of the zone, or whose next hash is not
// a whole one, are silently skipped (they cannot participate in proofs,
// dnsdata-go UF-072), and so are those with an unknown hash algorithm or flag
// (RFC 5155 §8.1, §8.2) or more iterations than MAX_NSEC3_ITERATIONS.
export interface Nsec3Candidate {
    owner:     string;
    ownerHash: Uint8Array;
    nsec3:     DNSRR_NSEC3;
}

export function nsec3_candidates(z: DNSSecZone, zone_name?: string): Nsec3Candidate[] {
    const out: Nsec3Candidate[] = [];
    for (const rr of denial_records(z, TYPE_NSEC3)) {
        const h = z.handler(rr);
        if (!(h instanceof DNSRR_NSEC3) || h.hash_algorithm !== NSEC3_HASH_SHA1) continue;
        if (h.flags > MAX_NSEC3_FLAGS || h.iterations > MAX_NSEC3_ITERATIONS) continue;
        const ownerHash = nsec3_owner_hash(rr.label, zone_name);
        if (ownerHash === null || h.next_hashed_owner.length !== NSEC3_HASH_OCTETS) continue;
        out.push({ owner: rr.label, ownerHash, nsec3: h });
    }
    return out;
}

// OptOutSpan is an Opt-Out NSEC3 covering the next closer name of a
// proof. An unsigned delegation may be there, so what the proof is for is
// not Secure (RFC 5155 §6, §9.2).
export interface OptOutSpan {
    readonly owner:      string; // the NSEC3
    readonly nextCloser: string; // the name it covers
}

// Denial is a proven denial: the human-readable reason and, when the
// proof rests on an Opt-Out NSEC3, its span. The denial is then Insecure,
// not Secure.
export interface Denial {
    readonly reason: string;
    readonly span?:  OptOutSpan;
}

// opt_out_span returns the span c, known to cover H(next_closer), stands
// for when it has the Opt-Out flag.
export function opt_out_span(c: Nsec3Candidate, next_closer: string): OptOutSpan | undefined {
    return c.nsec3.has_opt_out() ? { owner: c.owner, nextCloser: next_closer } : undefined;
}

function opt_out_reason(s: OptOutSpan): string {
    return `NSEC3 at ${s.owner} opt-out covers hash of ${s.nextCloser}`;
}

// opt_out_outcome is the Insecure hop outcome for a name in s.
export function opt_out_outcome(s: OptOutSpan): HopOutcome {
    return {
        verdict: Verdict.Insecure,
        insecureAt: s.nextCloser,
        insecureReason: opt_out_reason(s),
        reasonCode: ReasonCode.OptOut,
    };
}

// TypeBitmap is the type list of an NSEC or NSEC3 record.
interface TypeBitmap {
    covers_type(type: number): boolean;
}

// is_delegation reports whether n, a record of the zone named zone_name
// with the (original) owner name owner, is at a delegation point: NS
// without SOA, and not at the zone's own apex (an "ancestor delegation"
// record, RFC 6840 §4.1).
function is_delegation(n: TypeBitmap, zone_name: string, owner: string): boolean {
    return n.covers_type(TYPE_NS) && !n.covers_type(TYPE_SOA) && !equal_canonical_names(owner, zone_name);
}

// denies_below reports whether n can take part in denying names below
// owner: not at a delegation point, whose child zone holds them, nor at a
// DNAME, which redirects them (RFC 6840 §4.1, RFC 5155 §8.3).
export function denies_below(n: TypeBitmap, zone_name: string, owner: string): boolean {
    return !n.covers_type(TYPE_DNAME) && !is_delegation(n, zone_name, owner);
}

// encloses_names reports whether n, an NSEC3 matching a name, can be the one
// of a closest encloser: neither with DNAME, nor with NS and without SOA
// (RFC 5155 §8.3). Unlike denies_below that holds at the apex as well, where
// the SOA has to be.
export function encloses_names(n: TypeBitmap): boolean {
    return !n.covers_type(TYPE_DNAME) && (!n.covers_type(TYPE_NS) || n.covers_type(TYPE_SOA));
}

// denies_type_at reports whether n can deny qtype at owner. At a zone cut
// the DS belongs to the parent and every other type to the child, so the
// parent's record denies the DS only (RFC 6840 §4.1) and the one at a
// zone's own apex all but the DS (RFC 4035 §5.2). The root has no parent.
function denies_type_at(n: TypeBitmap, zone_name: string, owner: string, qtype: number): boolean {
    if (qtype !== TYPE_DS) return !is_delegation(n, zone_name, owner);
    const is_apex = n.covers_type(TYPE_SOA) || equal_canonical_names(owner, zone_name);
    return !is_apex || label_count(owner) === 0;
}

// nsec_covers reports whether c, a record of the zone named zone_name,
// proves that no rrset is at name: name is in its range, and not below an
// owner whose subdomains c says nothing about (denies_below).
export function nsec_covers(c: NsecCandidate, zone_name: string, name: string): boolean {
    return c.nsec.covers_name(c.owner, name) &&
        (denies_below(c.nsec, zone_name, c.owner) || !is_strict_subdomain(name, c.owner));
}

// is_qtype_or_meta reports whether t is in the range set aside for QTYPEs
// and Meta-TYPEs, such as * (RFC 6895 §3.1). A type bitmap never lists one
// (RFC 4034 §4.1.2), so its absence there says nothing about the data at
// the name (RFC 6840 §4.2).
export function is_qtype_or_meta(t: number): boolean {
    return FIRST_META_TYPE <= t && t <= LAST_META_TYPE;
}

// nsec_denies_type reports whether c, a record of the zone named
// zone_name, is at name and proves that qtype is not. It proves so for no
// QTYPE or Meta-TYPE: a name with an NSEC has records.
export function nsec_denies_type(c: NsecCandidate, zone_name: string, name: string, qtype: number): boolean {
    return !is_qtype_or_meta(qtype) && c.nsec.matches_name(c.owner, name) &&
        c.nsec.proves_no_data(qtype) && denies_type_at(c.nsec, zone_name, name, qtype);
}

// nsec_shows_empty_non_terminal reports whether c, which covers name,
// proves it to be an empty non-terminal, a name that exists without
// records: its next name is below it (RFC 4592 §2.2.2).
export function nsec_shows_empty_non_terminal(c: NsecCandidate, name: string): boolean {
    return is_strict_subdomain(c.nsec.next_domain, name);
}

// nsec3_denies_type reports whether c, a record of the zone named
// zone_name already known to match H(name), proves that qtype is not at
// name. A QTYPE or Meta-TYPE is denied only by an empty bitmap, that of an
// empty non-terminal.
export function nsec3_denies_type(c: Nsec3Candidate, zone_name: string, name: string, qtype: number): boolean {
    if (is_qtype_or_meta(qtype) && c.nsec3.covered_types.length > 0) return false;
    return c.nsec3.proves_no_data(qtype) && denies_type_at(c.nsec3, zone_name, name, qtype);
}

export function bytes_equal(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
        if (a[i] !== b[i]) return false;
    }
    return true;
}

// prove_no_ds_with_nsec searches for a matching-owner NSEC at the
// parent with the no-DS bitmap shape. The candidate must verify under
// the parent's keys, by an RRSIG whose signer is parentName.
export function prove_no_ds_with_nsec(parent: DNSSecZone, parentName: string, childName: string,
                                      work: Work = new Work()): string | null {
    // Records with one owner are of one RRset, which verifies or does not:
    // an answer can have thousands of them.
    let checked: string | undefined;
    let verifies = false;
    for (const rr of parent.find_rrset(childName, TYPE_NSEC)) {
        const nsec = parent.handler(rr);
        if (!(nsec instanceof DNSRR_NSEC) || !nsec.proves_no_ds()) continue;
        if (rr.label !== checked) {
            checked = rr.label;
            verifies = work.sigs.verifies_in(parent, parentName, rr.label, TYPE_NSEC);
        }
        if (!verifies) continue;
        return `NSEC at ${rr.label} asserts NS without DS`;
    }
    return null;
}

// prove_no_ds_with_nsec3 searches the parent for either:
//   - A matching NSEC3 whose owner-hash equals H(childName) and whose
//     bitmap has the no-DS shape; or
//   - A closest encloser proof for childName in which the NSEC3 covering
//     the next closer name has the opt-out flag set (RFC 5155 §8.6,
//     §8.9). An NSEC3 that covers H(childName) is no proof by itself:
//     childName may be below a signed delegation.
// Matching denial is tried first so the cheap case wins.
export function prove_no_ds_with_nsec3(parent: DNSSecZone, parentName: string, childName: string,
                                       work: Work = new Work()): string | null {
    const nsec3s = work.hashes.nsec3s_of(parent, parentName);
    return nsec3_matching_no_ds(parent, parentName, nsec3s, childName, work)
        ?? nsec3_opt_out_no_ds(parent, parentName, nsec3s, childName, work);
}

// nsec3_matching_no_ds: a matching NSEC3 (owner-hash == H(childName))
// with the no-DS bitmap shape, verified under the parent's keys.
function nsec3_matching_no_ds(parent: DNSSecZone, parentName: string, nsec3s: Nsec3Set,
                              childName: string, work: Work): string | null {
    for (const c of nsec3s.matching(childName)) {
        if (!c.nsec3.proves_no_ds()) continue;
        if (!work.sigs.verifies_in(parent, parentName, c.owner, TYPE_NSEC3)) continue;
        return `NSEC3 at ${c.owner} (matching hash) asserts NS without DS`;
    }
    return null;
}

// nsec3_opt_out_no_ds: a closest encloser proof whose next closer name is
// in an Opt-Out span, verified under the parent's keys (RFC 5155 §8.9).
function nsec3_opt_out_no_ds(parent: DNSSecZone, parentName: string, nsec3s: Nsec3Set,
                             childName: string, work: Work): string | null {
    const span = closest_encloser_proof_nsec3(parent, parentName, nsec3s, childName, work)?.span;
    return span ? opt_out_reason(span) : null;
}

// prove_no_ds attempts to prove from parent, the zone named parentName,
// that childName has no DS record. parentName is the signer the proof's
// RRSIGs must name (SigChecker.verifies_in). Returns a short human-readable
// reason on success, or null when no usable proof is present.
//
// Signature verification failures simply skip that candidate proof;
// the verifier's job here is to *try* and quietly give up if it
// can't (RFC 4035 §5.4 / RFC 5155 §8.9).
export function prove_no_ds(parent: DNSSecZone, parentName: string, childName: string): string | null {
    return no_ds_proof(parent, parentName, childName)?.reason ?? null;
}

// NoDSProof is an Insecure delegation found by no_ds_proof: the reason
// code (ReasonCode.NoDS when the DS is proven absent, ReasonCode.OptOut
// for an Opt-Out span; dnsdata-go UF-019) and the human-readable reason.
export interface NoDSProof {
    code:   ReasonCode;
    reason: string;
}

// no_ds_proof is prove_no_ds with the reason code; null when no usable
// proof is present.
export function no_ds_proof(parent: DNSSecZone, parentName: string, childName: string,
                            work: Work = new Work()): NoDSProof | null {
    const nsec = prove_no_ds_with_nsec(parent, parentName, childName, work);
    if (nsec) return { code: ReasonCode.NoDS, reason: nsec };
    const nsec3s = work.hashes.nsec3s_of(parent, parentName);
    const proven = nsec3_matching_no_ds(parent, parentName, nsec3s, childName, work);
    if (proven) return { code: ReasonCode.NoDS, reason: proven };
    const optOut = nsec3_opt_out_no_ds(parent, parentName, nsec3s, childName, work);
    return optOut ? { code: ReasonCode.OptOut, reason: optOut } : null;
}
