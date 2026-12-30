// Chain walker: validate, validate_one_hop, validate_root,
// descend_into, resolve_leaf, load_records, plus the supporting
// summarisation / DS-anchor helpers.
//
// Ports dnsdata-go `verifier/chain.go`.

import * as crypto from 'crypto';
import { ResourceRecord } from '../zone/dns_zone';
import { unix_seconds } from '../dnssec/clock';
import { DNSSecZone, KeyVerifyMode } from '../dnssec/dnssec_zone';
import { DNSKey, DNSRR_DS, DNSRR_NSEC } from '../dnssec/dnssec_rr';
import { RRSig } from '../dnssec/rrsig';
import { decode_hex, without_space } from '../dnssec/presentation';
import { type RootAnchorDS } from '../dnssec/root_anchors';
import { StringToRRType } from '../types/dns_type_table';
import { equal_canonical_names } from '../dnssec/dnssec_util';
import { canonical_name } from '../wire/canonical_name';
import { domain_name2wire } from '../wire/dns_wire';
import { split_labels } from '../wire/escape';
import { Verdict, MAX_ALIAS_HOPS, combine_verdicts } from './verdict';
import { DSSummary, HopOutcome, KeySummary, Result, SigCheck, ZoneStep, in_go_order } from './result';
import { SigStatus, verifiable_algorithm } from '../dnssec/sigcheck';
import { add_step, add_zone_sigs } from './sigcheck';
import { StepKind, emit, emit_alias, emit_lookup, emit_verdict } from './events';
import { discover_cuts, end_memo, recall, remember, start_memo } from './cut';
import {
    VerifierChainTimeoutError,
    VerifierInvalidQNameError,
    VerifierResolverError,
} from './errors';
import {
    type Verifier,
    check_aborted,
    error_message,
    is_abort_error,
    normalize_qname,
    qtype_mnemonic,
} from './verifier';
import { try_cname, try_dname } from './alias';
import { type Denial, is_qtype_or_meta, no_ds_proof, opt_out_outcome } from './negative';
import { ancestors_of, prove_no_data, prove_nx_domain } from './leaf_negative';
import { check_wildcard, proven_wildcard } from './wildcard';
import { build_answer } from './answer';
import { negative_soa } from './negative_soa';
import { ReasonCode, bogus_outcome, check_rrset } from './reason';
import { MAX_SIG_CHECKS, type SigChecker, rrsigs_over } from './sig_checks';
import { type Work, end_work, start_work, work_of } from './work';

const CLASS_IN = 1;

const TYPE_DNSKEY = StringToRRType('DNSKEY');
const TYPE_DS     = StringToRRType('DS');
const TYPE_RRSIG  = StringToRRType('RRSIG');
const TYPE_DNAME  = StringToRRType('DNAME');
const TYPE_CNAME  = StringToRRType('CNAME');
const TYPE_NSEC   = StringToRRType('NSEC');
const TYPE_NS     = StringToRRType('NS');
const TYPE_SOA    = StringToRRType('SOA');

// DS digest types (RFC 4034 §5.1.3, RFC 4509 §5, RFC 6605 §2).
const DIGEST_SHA1   = 1;
const DIGEST_SHA256 = 2;
const DIGEST_SHA384 = 4;

// Walks the DNSSEC chain of trust from the root zone down to
// (qname, qtype), chasing CNAME / DNAME redirections up to
// [MAX_ALIAS_HOPS] hops, and returns the combined classification.
//
// The final verdict is the worst-of across every hop: any Bogus
// hop yields Bogus, any Insecure hop yields Insecure, any
// Indeterminate hop yields Indeterminate, otherwise Secure (or the
// terminal hop's secure-negative variant). Aliases are recorded
// in result.aliases in the order they were followed; the terminal
// qname is the `target` of the last alias.
//
// Returns Result.verdict = Bogus for verified-but-broken chains
// (including alias loops and hop-count overflow); throws
// (VerifierError or subclass) when the chain could not be walked
// at all (resolver failure, abort, invalid qname). A failing verdict
// carries a machine-readable result.reasonCode; result_error(result)
// turns it into the matching Error subclass.
export async function validate(v: Verifier, qname: string, qtype: number, signal?: AbortSignal): Promise<Result> {
    if (!qname) {
        throw new VerifierInvalidQNameError('verifier: qname is empty');
    }
    check_qname(qname);
    unix_seconds(v.now); // throws before any query when the clock gives no time
    const result: Result = {
        verdict: Verdict.Indeterminate,
        chain: [],
        evidence: { dnskeys: {}, dses: {}, rrsigs: {} },
    };
    start_work(result, () => new_zone(v));
    if (v.cutDiscovery === 'signer') start_memo(result);
    try {
        return in_go_order(await walk(v, qname, qtype, result, signal));
    } finally {
        end_memo(result);
        end_work(result);
    }
}

// check_qname throws VerifierInvalidQNameError when qname has no wire form, so
// that no query is made for it.
function check_qname(qname: string): void {
    try {
        domain_name2wire(qname.trim());
    } catch (err) {
        throw new VerifierInvalidQNameError(`verifier: ${err instanceof Error ? err.message : String(err)}`);
    }
}

// walk is validate() past the argument check: the hops from qname.
async function walk(v: Verifier, qname: string, qtype: number, result: Result, signal?: AbortSignal): Promise<Result> {
    let currentQname = normalize_qname(qname);
    const seen = new Set<string>();
    let combined: Verdict = Verdict.Indeterminate;
    let combinedSet = false;

    for (let hop = 0; hop <= MAX_ALIAS_HOPS; hop++) {
        check_aborted(signal);
        if (seen.has(currentQname)) {
            set_bogus(result, currentQname, 'alias loop detected', ReasonCode.AliasLoop);
            emit_verdict(v, result, currentQname);
            return result;
        }
        seen.add(currentQname);

        const walked = await validate_one_hop(v, currentQname, qtype, result, signal);
        const outcome = beyond_sig_checks(result, currentQname) ?? walked;

        if (!combinedSet) {
            combined = outcome.verdict;
            combinedSet = true;
        } else {
            combined = combine_verdicts(combined, outcome.verdict);
        }

        if (outcome.alias) {
            outcome.alias.verdict = outcome.verdict;
            if (!result.aliases) result.aliases = [];
            result.aliases.push(outcome.alias);
            emit_alias(v, outcome.alias);
            currentQname = outcome.alias.target;
            continue;
        }

        apply_outcome(result, outcome, combined);
        emit_verdict(v, result, currentQname);
        return result;
    }

    // Alias chain longer than MAX_ALIAS_HOPS without resolving.
    set_bogus(result, currentQname, `alias chain exceeded ${MAX_ALIAS_HOPS} hops`, ReasonCode.AliasLimit);
    emit_verdict(v, result, currentQname);
    return result;
}

// beyond_sig_checks is the Bogus outcome of the hop for qname when the
// signature checks of result are exhausted, otherwise null. The verdict is
// neither Secure nor Insecure then: a record left unchecked may be the one
// that decides.
function beyond_sig_checks(result: Result, qname: string): HopOutcome | null {
    if (!work_of(result).sigs.exhausted) return null;
    return bogus_outcome(qname, `more than ${MAX_SIG_CHECKS} signature checks`, ReasonCode.SigCheckLimit);
}

// apply_outcome sets the combined verdict on result and carries the
// terminal hop's diagnostic strings, so the reported location matches
// the final verdict.
function apply_outcome(result: Result, outcome: HopOutcome, combined: Verdict): void {
    result.verdict = combined;
    if (outcome.bogusAt)        result.bogusAt = outcome.bogusAt;
    if (outcome.bogusReason)    result.bogusReason = outcome.bogusReason;
    if (outcome.insecureAt)     result.insecureAt = outcome.insecureAt;
    if (outcome.insecureReason) result.insecureReason = outcome.insecureReason;
    if (outcome.reasonCode)     result.reasonCode = outcome.reasonCode;
    if (outcome.negativeReason) result.negativeReason = outcome.negativeReason;
    if (outcome.wildcard)       result.wildcard = outcome.wildcard;
    // Only a Secure result carries the answer: a Secure terminal
    // hop behind an Insecure alias hop combines to Insecure.
    if (result.verdict === Verdict.Secure && outcome.answer) {
        result.answer = outcome.answer;
    }
    // Likewise only a secure negative result carries the SOA.
    if ((result.verdict === Verdict.SecureNoData || result.verdict === Verdict.SecureNXDomain)
        && outcome.negativeSoa) {
        result.negativeSoa = outcome.negativeSoa;
    }
}

// set_bogus records a Bogus verdict decided outside a hop outcome.
function set_bogus(result: Result, at: string, reason: string, code: ReasonCode): void {
    result.verdict = Verdict.Bogus;
    result.bogusAt = at;
    result.bogusReason = reason;
    result.reasonCode = code;
}

// new_zone returns an empty zone whose RRSIG checks use the verifier's
// clock (RFC 4035 §5.3.1: a signature outside its validity window does
// not verify) and the signatures it remembers, and whose handlers come from
// the verifier's registry.
function new_zone(v: Verifier): DNSSecZone {
    const zone = new DNSSecZone();
    zone.set_clock(v.now);
    zone.set_verified_signatures(v.verifiedSignatures ?? null);
    zone.set_registry(v.registry);
    return zone;
}

// validate_one_hop runs a single chain walk + leaf resolution
// against (qname, qtype). It mutates result.chain / result.evidence
// as it walks, but does NOT touch result.verdict / result.aliases
// — that is validate()'s responsibility.
async function validate_one_hop(v: Verifier, qname: string, qtype: number, result: Result, signal?: AbortSignal): Promise<HopOutcome> {
    // Step 1: load + verify the root zone.
    const root = await validate_root(v, result, signal);
    if (!(root instanceof DNSSecZone)) return root;

    // Step 2: descend through each label boundary that is actually
    // a zone cut (with cutDiscovery 'signer', through the cuts found
    // from the signers; see zone_names). Empty non-terminals (no DS,
    // but a deeper name IS a cut) must be skipped, not treated as the
    // leaf.
    const { names, bySigner } = await zone_names(v, qname, qtype, result, signal);
    let currentZone = root;
    let currentName = '.';
    for (const childName of names) {
        check_aborted(signal);
        // The DS at a zone cut is data of the parent zone, whose keys sign
        // it (RFC 4035 §2.4): a query for it ends there.
        const wantsDS = qtype === TYPE_DS && childName === qname;
        const d = await descend_into(v, currentZone, currentName, childName, wantsDS, result, signal);
        const beyond = beyond_sig_checks(result, qname);
        if (beyond) return beyond;
        if (d.status === 'descended' || d.status === 'bogus') {
            add_step(v, result, summarize_zone(childName, d.zone ?? null, d.answer,
                d.status === 'descended' ? d.ksk : null, d.sigs));
        }
        switch (d.status) {
        case 'descended':
            currentZone = d.zone;
            currentName = childName;
            break;
        case 'insecure':
            return {
                verdict: Verdict.Insecure,
                insecureAt: childName,
                insecureReason: d.reason,
                reasonCode: d.code,
            };
        case 'bogus':
            return bogus_outcome(childName, d.reason, d.code);
        case 'no-cut':
            // childName is not a zone cut under currentZone: most often
            // qname itself (leaf resolution follows the loop), but it
            // can be an empty non-terminal between two real cuts.
            break;
        }
    }

    check_aborted(signal);
    return resolve_leaf(v, currentZone, currentName, qname, qtype, bySigner, result, signal);
}

// zone_names returns the zone cuts below the root to descend through:
// those found from the signers with cutDiscovery 'signer', from the top
// down, or every name from the top label down to qname otherwise.
// bySigner is true in the first case. It reports a fallback with
// StepKind.CutFallback.
async function zone_names(v: Verifier, qname: string, qtype: number, result: Result,
                          signal?: AbortSignal): Promise<{ names: string[]; bySigner: boolean }> {
    if (v.cutDiscovery !== 'signer') return { names: descendant_zones(qname), bySigner: false };
    const found = await discover_cuts(v, qname, qtype,
        (name, t) => fetch_records(v, name, t, result, signal));
    if ('fallback' in found) {
        emit(v, StepKind.CutFallback, qname, found.fallback);
        return { names: descendant_zones(qname), bySigner: false };
    }
    return { names: found.cuts, bySigner: true };
}

// insecure_below stands in, with cutDiscovery 'signer', for the DS
// lookups the label walk makes at the names below the signer's zone down
// to qname: each of them, from the top down, gets the same no-DS test
// (RFC 4035 §5.4, RFC 5155 §8.9, §9.2), against the denial records the
// answer carried into zone. A name shown to be a delegation without DS, or
// with a closest encloser proof whose NSEC3 covering the next closer name
// has the Opt-Out flag, makes the hop Insecure there, as the label walk
// would; otherwise it returns null.
function insecure_below(zone: DNSSecZone, zoneName: string, qname: string, result: Result): HopOutcome | null {
    let below = zoneName === '.';
    for (const name of descendant_zones(qname)) {
        if (!below) {
            below = equal_canonical_names(name, zoneName);
            continue;
        }
        const d = no_ds_descent(zone, zoneName, name, result);
        if (d.status === 'insecure') {
            return { verdict: Verdict.Insecure, insecureAt: name, insecureReason: d.reason, reasonCode: d.code };
        }
    }
    return null;
}

// validate_root loads the root DNSKEY rrset, matches it against the
// configured trust anchors, and verifies the rrset signature. It adds
// the root's step to the chain and returns the root zone, or the Bogus
// outcome when the root does not validate.
async function validate_root(v: Verifier, result: Result, signal?: AbortSignal): Promise<DNSSecZone | HopOutcome> {
    const rootZone = new_zone(v);
    await load_records(v, rootZone, '.', TYPE_DNSKEY, result, signal);

    // Only the anchor-matched keys are trusted; the DNSKEY rrset counts
    // as verified only through an RRSIG made by one of them.
    const rootKSKs = match_ksks_with_anchors(v, rootZone, work_of(result).sigs);
    if (rootKSKs.length === 0) {
        add_step(v, result, summarize_zone('.', rootZone, null, null, []));
        return bogus_outcome('.', anchor_mismatch(v), ReasonCode.TrustAnchorMismatch);
    }
    work_of(result).sigs.trust('.', rootKSKs);
    const check = check_rrset(v, rootZone, '.', '.', TYPE_DNSKEY, KeyVerifyMode.KSK, result);
    if (!check.ok) {
        add_step(v, result, summarize_zone('.', rootZone, null, null, check.sigs));
        return bogus_outcome('.', 'root DNSKEY rrset signature did not verify', check.code);
    }
    add_step(v, result, summarize_zone('.', rootZone, null, signing_ksk(rootKSKs, check.sigs), check.sigs));
    return with_verified_keys(v, rootZone, '.', work_of(result));
}

// signing_ksk returns the authenticated KSK that signed a zone's DNSKEY
// rrset: the first of ksks named by a verified RRSIG in sigs (the DNSKEY
// rrset's checks), or the first of ksks when none is (which a verified
// rrset rules out).
function signing_ksk(ksks: DNSKey[], sigs: readonly SigCheck[]): DNSKey {
    for (const s of sigs) {
        if (s.result !== SigStatus.Verified) continue;
        const k = ksks.find((key) => key.key_tag === s.keyTag && key.algorithm === s.algorithm);
        if (k !== undefined) return k;
    }
    return ksks[0];
}

// Descent is the outcome of one descend_into step.
// sigs are the DS, then DNSKEY, RRSIG checks made; answer is the answer to
// the DS query, and zone the child zone once its DNSKEYs are loaded.
type Descent =
    | { status: 'descended'; answer: DNSSecZone; zone: DNSSecZone; ksk: DNSKey; sigs: SigCheck[] }
    | { status: 'insecure'; reason: string; code: ReasonCode }
    | { status: 'no-cut' }
    | { status: 'bogus'; reason: string; code?: ReasonCode; answer: DNSSecZone; zone?: DNSSecZone; sigs: SigCheck[] };

// descend_into walks one level of the chain: load and verify the DS
// rrset for childName at parentName, then load and verify the DNSKEY
// rrset for childName, returning the child zone if both verify. parent
// holds the DNSKEYs of the zone parentName; the DS or the proof comes from
// the answer to the DS query alone.
//
// When the parent returns no DS records, it looks in the same response
// for an NSEC / NSEC3 proof of no-DS: a valid proof makes childName an
// Insecure delegation; without one childName is not a zone cut, so a
// DS query at a non-cut name (e.g. qname itself) still proceeds to leaf
// resolution. With wantsDS the DS itself is what the query is for, and
// childName is not a cut when it has one.
async function descend_into(v: Verifier, parent: DNSSecZone, parentName: string, childName: string,
                            wantsDS: boolean, result: Result, signal?: AbortSignal): Promise<Descent> {
    const { answer, count } = await load_answer(v, parent, parentName, childName, TYPE_DS, result, signal);
    if (count === 0) return no_ds_descent(answer, parentName, childName, result);
    if (wantsDS) return { status: 'no-cut' };

    const dsCheck = check_rrset(v, answer, parentName, childName, TYPE_DS, KeyVerifyMode.None, result);
    if (!dsCheck.ok) {
        return {
            status: 'bogus', reason: `DS rrset for ${childName} did not verify under ${parentName}`,
            code: dsCheck.code, answer, sigs: dsCheck.sigs,
        };
    }
    const { failed } = check_wildcard(answer, parentName, childName, TYPE_DS, work_of(result));
    if (failed?.verdict === Verdict.Insecure) {
        return { status: 'insecure', reason: failed.insecureReason ?? '', code: ReasonCode.OptOut };
    }
    if (failed) {
        return {
            status: 'bogus', reason: failed.bogusReason ?? '', code: failed.reasonCode, answer, sigs: dsCheck.sigs,
        };
    }
    if (ds_set_unusable(answer, childName)) {
        return {
            status: 'insecure',
            reason: `no DS for ${childName} at ${parentName} has a supported algorithm and digest type`,
            code: ReasonCode.DSUnsupported,
        };
    }

    // The child zone gets no parent: the keys that may sign its DNSKEY
    // rrset are exactly those matched below, against the DS rrset that
    // has just verified, and no other DS in the answer counts.
    const zone = new_zone(v);
    await load_records(v, zone, childName, TYPE_DNSKEY, result, signal);

    // Only the keys matching the validated DS rrset are trusted.
    const match = match_ksks_with_ds(zone, answer, childName, work_of(result).sigs);
    if (!Array.isArray(match)) return { status: 'bogus', ...match, answer, zone, sigs: dsCheck.sigs };
    work_of(result).sigs.trust(childName, match);

    const dnskeyCheck = check_rrset(v, zone, childName, childName, TYPE_DNSKEY, KeyVerifyMode.KSK, result);
    const sigs = [...dsCheck.sigs, ...dnskeyCheck.sigs];
    if (!dnskeyCheck.ok) {
        return {
            status: 'bogus', reason: `DNSKEY rrset for ${childName} did not verify under its own KSK`,
            code: dnskeyCheck.code, answer, zone, sigs,
        };
    }
    const verified = with_verified_keys(v, zone, childName, work_of(result));
    return { status: 'descended', answer, zone: verified, ksk: signing_ksk(match, dnskeyCheck.sigs), sigs };
}

// with_verified_keys returns a zone holding, of the records of z, the answer
// to the DNSKEY query for the zone named name, the DNSKEY rrset at name,
// which has just verified, with its RRSIGs. Signatures over the zone's data
// are checked with these keys from now on (SigChecker.set_keys).
function with_verified_keys(v: Verifier, z: DNSSecZone, name: string, work: Work): DNSSecZone {
    const out = new_zone(v);
    for (const rr of z.find_rrset(name, TYPE_DNSKEY)) out.add_rr(rr);
    for (const { rr } of rrsigs_over(z, name, TYPE_DNSKEY, name)) out.add_rr(rr);
    work.sigs.set_keys(out, name);
    return out;
}

// no_ds_descent classifies a childName for which parentZone, the zone
// named parentName, returned no DS: an Insecure delegation when a no-DS
// proof verifies, otherwise not a zone cut.
function no_ds_descent(parentZone: DNSSecZone, parentName: string, childName: string, result: Result): Descent {
    // A name below a DNAME is never a zone cut (RFC 6672 §2.4), and
    // denial records for the DNAME owner say nothing about it
    // (RFC 6840 §4.1). Leaf resolution follows the DNAME.
    if (below_dname(parentZone, childName)) return { status: 'no-cut' };
    // RFC 4035 §5.4 / RFC 5155 §8.9: a valid proof that no DS exists, or
    // that childName is in an Opt-Out span, classifies this delegation as
    // Insecure.
    const proof = no_ds_proof(parentZone, parentName, childName, work_of(result));
    return proof ? { status: 'insecure', reason: proof.reason, code: proof.code } : { status: 'no-cut' };
}

// resolve_leaf handles the final step of a hop: load the answer to
// qname/qtype, one of the zone apex of name currentName, and either
// return a terminal verdict or surface an alias hop. CNAME at qname and
// DNAME at any proper ancestor of qname are followed; a missing rrset
// falls through to NSEC / NSEC3 negative proofs. The verdict comes from
// this answer alone. bySigner (cuts found with cutDiscovery 'signer')
// first runs the no-DS test the label walk would have made below
// currentName (insecure_below).
async function resolve_leaf(v: Verifier, apex: DNSSecZone, currentName: string, qname: string, qtype: number,
                            bySigner: boolean, result: Result, signal?: AbortSignal): Promise<HopOutcome> {
    const { answer: currentZone, count: added } =
        await load_answer(v, apex, currentName, qname, qtype, result, signal);
    if (bySigner) {
        const hop = insecure_below(currentZone, currentName, qname, result);
        if (hop) return hop;
    }
    if (added > 0) {
        // An RRSIG is not signed itself (RFC 4035 §2.2), so an answer of
        // RRSIGs is neither Secure nor Bogus.
        if (qtype === TYPE_RRSIG || (qtype === TYPE_NSEC && holds_parent_nsec(currentZone, qname))) {
            return { verdict: Verdict.Indeterminate };
        }
        const check = check_rrset(v, currentZone, currentName, qname, qtype, KeyVerifyMode.None, result);
        if (!check.ok) {
            // The CNAME synthesised from a DNAME has no RRSIG.
            const dname = qtype === TYPE_CNAME
                ? through_dname(v, currentZone, currentName, qname, qtype, result) : null;
            if (dname) return dname;
            add_zone_sigs(v, result, currentName, check.sigs);
            return bogus_outcome(currentName,
                `RRSIG over ${qname}/${qtype_mnemonic(qtype)} did not verify`, check.code);
        }
        // Verified. RFC 4035 §5.3.2: if the Labels field of the RRSIG
        // that verifies is fewer than qname's label count, not
        // counting a leading asterisk label, the rrset was
        // synthesised from a wildcard, and §5.3.4 also requires a
        // proof that the next-closer name does not exist — otherwise
        // the wildcard rrset could be replayed at a name that
        // actually has its own rrset.
        const wc = proven_wildcard(v, currentZone, currentName, qname, qtype, check.sigs, result);
        if (wc.failed) return wc.failed;
        const answer = build_answer(v, currentZone, currentName, qname, qtype, work_of(result).sigs);
        if (wc.wildcard) return { verdict: Verdict.Secure, wildcard: wc.wildcard, answer };
        return { verdict: Verdict.Secure, answer };
    }

    // qtype rrset is absent. Look for a CNAME (at qname) or DNAME
    // (at a proper ancestor) BEFORE declaring NODATA. The resolver
    // may have placed those records into currentZone while answering
    // the qtype query — real DNS responses include CNAME/DNAME at
    // the same name even when the question asked for, say, A.
    // The Validate outer loop will start a fresh chain walk for the
    // rewritten target on the next hop.
    //
    // DNAME goes first: a DNAME answer also carries the CNAME
    // synthesised from it, and that CNAME has no RRSIG of its own
    // (RFC 6672 §5.3.1), so trying CNAME first would report the signed
    // DNAME as Bogus. The target is derived from the DNAME; the
    // synthesised CNAME is not used.
    const dname = through_dname(v, currentZone, currentName, qname, qtype, result);
    if (dname) return dname;
    const cname = follows_cname(qtype) ? try_cname(v, currentZone, currentName, qname, result) : null;
    if (cname) return cname;

    // No alias — fall back to negative-existence proofs.
    const work = work_of(result);
    const noData = prove_no_data(currentZone, currentName, qname, qtype, work);
    if (noData) return denial_outcome(v, Verdict.SecureNoData, noData, currentZone, currentName, work);
    const nxDomain = prove_nx_domain(currentZone, currentName, qname, work);
    if (nxDomain) return denial_outcome(v, Verdict.SecureNXDomain, nxDomain, currentZone, currentName, work);
    return { verdict: Verdict.Indeterminate };
}

// follows_cname reports whether a query for qtype goes on at the target of
// a CNAME (RFC 1034 §3.6.2): not one for the CNAME or for *, which the
// CNAME matches, nor for the types that are at the same name as it
// (RFC 4035 §2.5).
function follows_cname(qtype: number): boolean {
    return qtype !== TYPE_CNAME && qtype !== TYPE_NSEC && qtype !== TYPE_RRSIG && !is_qtype_or_meta(qtype);
}

// through_dname returns the hop of a DNAME above qname, or null when there
// is none. A query for the CNAME does not go on at the DNAME's target:
// qname has a CNAME, the one synthesised from the DNAME (RFC 6672 §3.1).
// It has no RRSIG to make it a Secure answer, so the hop is Indeterminate
// once the DNAME has verified.
function through_dname(v: Verifier, zone: DNSSecZone, zoneName: string, qname: string, qtype: number,
                       result: Result): HopOutcome | null {
    const hop = try_dname(v, zone, zoneName, qname, result);
    return qtype === TYPE_CNAME && hop?.alias ? { verdict: Verdict.Indeterminate } : hop;
}

// holds_parent_nsec reports whether z holds, at name, the NSEC of the
// parent side of a zone cut: NS without SOA (RFC 4035 §5.2). A server of
// both zones may answer a query for the NSEC with it, alone or next to the
// child's (RFC 4035 §3), but it does not list the types at name, so such an
// answer is neither Secure nor Bogus. Its signature is not looked at: the
// verdict, Indeterminate, is that of an answer without the record.
function holds_parent_nsec(z: DNSSecZone, name: string): boolean {
    return z.find_rrset(name, TYPE_NSEC).some((rr) => {
        const n = z.handler(rr);
        return n instanceof DNSRR_NSEC && n.covers_type(TYPE_NS) && !n.covers_type(TYPE_SOA);
    });
}

// denial_outcome is the outcome of a hop that ends in denial, proven in
// zone: verdict, or Insecure when the proof rests on an Opt-Out span
// (RFC 5155 §9.2).
function denial_outcome(v: Verifier, verdict: Verdict, denial: Denial, zone: DNSSecZone, zoneName: string,
                        work: Work): HopOutcome {
    if (denial.span) return opt_out_outcome(denial.span);
    return { verdict, negativeReason: denial.reason, negativeSoa: negative_soa(v, zone, zoneName, work.sigs) };
}

// Issues one resolver Query and appends every returned record to
// z, capturing presentation values into result.evidence. Returns
// the number of records matching qtype (so the caller can detect
// a missing rrset).
//
// When a Cache is attached (via VerifierOptions.cache) the lookup
// goes through the cache first; a hit reuses the previously fetched
// records and skips the resolver entirely. Both hits and fresh
// fetches feed the same `apply_records` path so `result.evidence`
// is populated identically in either case. Resolver errors are
// NEVER cached.
async function load_records(
    v: Verifier,
    z: DNSSecZone,
    name: string,
    qtype: number,
    result: Result,
    signal?: AbortSignal,
): Promise<number> {
    const records = await fetch_records(v, name, qtype, result, signal);
    return apply_records(records, z, name, qtype, result);
}

// load_answer issues one query in the zone apex of name apexName and returns
// the answer as a zone of its own, with the count of apply_records. The
// answers of one zone are not joined: each carries all that its data or its
// denial takes (RFC 4035 §3.1, RFC 5155 §7.2), and a server may give the
// same RRset other data or signatures in the next. Only the DNSKEY rrset at
// the apex is the one that apex holds, which the walk has verified.
async function load_answer(v: Verifier, apex: DNSSecZone, apexName: string, name: string, qtype: number,
                           result: Result, signal?: AbortSignal): Promise<{ answer: DNSSecZone; count: number }> {
    const answer = new_zone(v);
    if (qtype === TYPE_DNSKEY && equal_canonical_names(name, apexName)) {
        for (const rr of apex.all_records()) answer.add_rr(rr);
    }
    const count = await load_records(v, answer, name, qtype, result, signal);
    return { answer, count };
}

// fetch_records returns the records of one lookup without placing them
// in a zone: from the call's memo (cutDiscovery 'signer' only, no
// event), else the Cache, else the resolver. A fetched answer goes to
// the cache and the memo.
//
// Only the records of class IN, the class asked for, are returned: an RRSIG
// is for an RRset of its own class (RFC 4035 §5.3.1), and neither a key nor
// data of another class is an answer (dnsdata-go UF-069).
async function fetch_records(
    v: Verifier,
    name: string,
    qtype: number,
    result: Result,
    signal?: AbortSignal,
): Promise<ResourceRecord[]> {
    const records = await lookup(v, name, qtype, result, signal);
    return records.every(is_class_in) ? records : records.filter(is_class_in);
}

const is_class_in = (rr: ResourceRecord): boolean => rr.rrclass === CLASS_IN;

// lookup is fetch_records with the records of every class.
async function lookup(
    v: Verifier,
    name: string,
    qtype: number,
    result: Result,
    signal?: AbortSignal,
): Promise<ResourceRecord[]> {
    check_aborted(signal);
    const memoised = recall(result, name, qtype);
    if (memoised !== undefined) return memoised;
    if (v.cache) {
        const cached = v.cache.get(name, qtype);
        if (cached !== undefined) {
            emit_lookup(v, StepKind.CacheHit, name, qtype);
            remember(result, name, qtype, cached);
            return cached;
        }
    }

    emit_lookup(v, StepKind.Query, name, qtype);
    let resp;
    try {
        resp = await v.resolver.query(name, qtype, signal);
    } catch (err: unknown) {
        if (is_abort_error(err) || signal?.aborted) {
            throw new VerifierChainTimeoutError(
                `verifier: chain walk aborted while querying ${name}/${qtype_mnemonic(qtype)}`,
                err,
            );
        }
        throw new VerifierResolverError(
            `verifier: resolver failed for ${name}/${qtype_mnemonic(qtype)}: ${error_message(err)}`,
            err,
        );
    }
    // Non-zero RCODE is surfaced as data by the resolver layer but
    // is a hard error for chain validation (RFC 4035 §5): we cannot
    // prove anything from a SERVFAIL or REFUSED. NXDOMAIN (3) and
    // NODATA (records empty, RCODE 0) are handled downstream as "no
    // records present" and need their own NSEC/NSEC3 proofs.
    if (resp.rcode !== 0 && resp.rcode !== 3) {
        throw new VerifierResolverError(
            `verifier: resolver returned RCODE=${resp.rcode} for ${name}/${qtype_mnemonic(qtype)}`,
        );
    }

    const records = resp.records;
    if (v.cache) v.cache.put(name, qtype, records);
    remember(result, name, qtype, records);
    return records;
}

// Appends each record to z, updates result.evidence for the
// DNSSEC-bookkeeping types, and returns the count of records of type
// qtype owned by name. Shared by the resolver-miss and cache-hit paths
// so the two produce indistinguishable bookkeeping.
//
// The owner check matters for recursive resolvers: they follow a
// CNAME or DNAME themselves and put the target's rrset (same type,
// different owner) into the same answer. Counting those would make
// the caller look for a qname rrset that is not there.
//
// A DNSKEY is taken only from the answer to the DNSKEY query for its
// own owner name, the rrset the descent authenticates. One carried in
// any other answer is dropped (from z and from result.evidence): once
// in z it would sign data checked in KeyVerifyMode.None without having
// been authenticated. For the same reason a z that holds that rrset
// already, because the walk verified it, keeps it as it is: a second
// answer to the query, which may differ from the first, adds no DNSKEY,
// and the records counted are the verified ones.
//
// An RRSIG is added once: each in z is checked.
function apply_records(records: ResourceRecord[], z: DNSSecZone, name: string, qtype: number, result: Result): number {
    let matching = qtype === TYPE_DNSKEY ? z.find_rrset(name, TYPE_DNSKEY).length : 0;
    const takesKeys = qtype === TYPE_DNSKEY && matching === 0;
    const work = work_of(result);
    work.next_answer();
    const seen = new Set(z.find_rrset(name, TYPE_RRSIG).map(content_key));
    for (const rr of records) {
        if (rr.type === TYPE_DNSKEY && (!takesKeys || !equal_canonical_names(rr.label, name))) {
            continue;
        }
        if (rr.type === TYPE_RRSIG) {
            const key = content_key(rr);
            if (seen.has(key)) continue;
            seen.add(key);
        }
        z.add_rr(rr);
        if (rr.type === TYPE_DNSKEY) {
            work.add_evidence(result.evidence, 'dnskeys', rr.label, rr.value);
        } else if (rr.type === TYPE_DS) {
            work.add_evidence(result.evidence, 'dses', rr.label, rr.value);
        } else if (rr.type === TYPE_RRSIG) {
            const key = `${rr.label}/${rrsig_covered_mnemonic(rr, z, qtype)}`;
            work.add_evidence(result.evidence, 'rrsigs', key, rr.value);
        }
        if (rr.type === qtype && equal_canonical_names(rr.label, name)) matching++;
    }
    return matching;
}

// content_key names an RRSIG record by its content: two that differ in the
// TTL are the same one (RFC 2181 §5).
function content_key(rr: ResourceRecord): string {
    return `${canonical_name(rr.label)} ${rr.rrclass} ${rr.value}`;
}

// Names the type an RRSIG covers, the type part of its evidence key, so
// that the signatures of one RRset share a key whatever query carried
// them (dnsdata-go UF-012). An RRSIG whose value does not parse falls
// back to the query type, the key used before.
function rrsig_covered_mnemonic(rr: ResourceRecord, z: DNSSecZone, qtype: number): string {
    const handler = z.handler(rr);
    return qtype_mnemonic(handler instanceof RRSig ? handler.type_covered : qtype);
}

// Returns every DNSKEY in the root zone whose DS digest matches one of
// the configured trust anchors. The SEP flag is not required
// (RFC 4034 §2.1.1). Each digest compared counts as a check of sigs; past
// its limit no key matches.
function match_ksks_with_anchors(v: Verifier, rootZone: DNSSecZone, sigs: SigChecker): DNSKey[] {
    const anchors = (v.anchors.ds ?? []).flatMap((anchor) => {
        const digest = anchor_digest(anchor);
        return digest === null || digest.length === 0 ? [] : [{ ...anchor, digest }];
    });
    return rootZone.find_dnskeys('.').filter((key) =>
        anchors.some((anchor) =>
            anchor.keyTag === key.key_tag && anchor.algorithm === key.algorithm &&
            sigs.take(1) && verify_anchor_digest(key, anchor)));
}

// anchor_digest reads the digest of a trust anchor, which white space may
// split (RFC 4034 §5.3), or returns null when it is not hexadecimal.
function anchor_digest(anchor: RootAnchorDS): Uint8Array | null {
    return decode_hex(without_space(anchor.digest));
}

// anchor_mismatch says why no root KSK is trusted, and which trust anchors
// have a digest that is empty or cannot be read: they are written by hand.
function anchor_mismatch(v: Verifier): string {
    const anchors = v.anchors.ds ?? [];
    if (anchors.length === 0) return 'no trust anchors configured';
    const why = anchors.map((anchor) => {
        const digest = anchor_digest(anchor);
        const what = `; the digest of the anchor with key tag ${anchor.keyTag} is`;
        if (digest === null) return `${what} not hexadecimal: "${anchor.digest}"`;
        return digest.length === 0 ? `${what} empty` : '';
    });
    return `verifier: root KSK does not match any trust anchor${why.join('')}`;
}

// Returns the proper-suffix zone names of qname from shallowest to
// deepest, excluding the root and INCLUDING qname itself. The
// inclusion of qname lets the descent loop notice a "qname is not a
// cut" case (no DS at qname → leaf resolution).
//
//   "www.example.com." → ["com.", "example.com.", "www.example.com."]
//
// Exported for tests.
export function descendant_zones(qname: string): string[] {
    qname = normalize_qname(qname);
    if (qname === '.') return [];
    const labels = split_labels(qname); // escaped dots stay in their label (UF-014)
    const out: string[] = [];
    for (let i = labels.length - 1; i >= 0; i--) {
        out.push(labels.slice(i).join('.') + '.');
    }
    return out;
}

// summarize_zone collects a ZoneStep for the result chain. The DNSKEYs
// are read from z (null when the walk did not load them), the DS
// records from parent, which the descent loaded them into (null for the
// root). ksk is null on the step of a zone that did not validate.
function summarize_zone(zoneName: string, z: DNSSecZone | null, parent: DNSSecZone | null, ksk: DNSKey | null,
                        sigs: SigCheck[]): ZoneStep {
    const step: ZoneStep = { zone: zoneName };
    const dnskeys = z === null ? [] : summarize_dnskeys(zoneName, z);
    if (dnskeys.length > 0) step.dnskeys = dnskeys;
    const dsDigests = parent === null ? [] : summarize_ds(zoneName, parent);
    if (dsDigests.length > 0) step.dsDigests = dsDigests;
    if (ksk !== null) {
        step.signedBy = {
            keyTag: ksk.key_tag,
            algorithm: ksk.algorithm,
            sep: ksk.is_secure_entry_point(),
        };
    }
    if (sigs.length > 0) step.signatures = sigs;
    return step;
}

// summarize_dnskeys lists the DNSKEYs at zoneName held by z.
function summarize_dnskeys(zoneName: string, z: DNSSecZone): KeySummary[] {
    return z.find_rrset(zoneName, TYPE_DNSKEY)
        .map((rr) => z.handler(rr))
        .filter((h): h is DNSKey => h instanceof DNSKey)
        .map((h) => ({ keyTag: h.key_tag, algorithm: h.algorithm, sep: h.is_secure_entry_point() }));
}

// summarize_ds lists the DS records for zoneName held by parent.
function summarize_ds(zoneName: string, parent: DNSSecZone): DSSummary[] {
    return parent.find_rrset(zoneName, TYPE_DS)
        .map((rr) => parent.handler(rr))
        .filter((h): h is DNSRR_DS => h instanceof DNSRR_DS)
        .map((h) => ({ keyTag: h.key_tag, algorithm: h.algorithm, digestType: h.digest_type }));
}

// Returns every DNSKEY in childZone whose DS digest matches one of the
// DS records at parentZone under childName (the caller has validated
// that DS rrset), or why there is none: the child has no DNSKEY rrset
// (no-dnskey), or no key matches (ds-mismatch). The DS records of SHA-1
// are left out where one of SHA-256 is there (without_sha1). The SEP flag
// is not required (RFC 4034 §2.1.1). Each digest compared counts as a
// check of sigs; past its limit no key matches.
function match_ksks_with_ds(childZone: DNSSecZone, parentZone: DNSSecZone,
                            childName: string, sigs: SigChecker): DNSKey[] | { reason: string; code: ReasonCode } {
    if (childZone.find_rrset(childName, TYPE_DNSKEY).length === 0) {
        return { reason: `verifier: no DNSKEY records at ${childName}`, code: ReasonCode.NoDNSKEY };
    }
    const dses = without_sha1(parentZone.find_rrset(childName, TYPE_DS)
        .map((rr) => parentZone.handler(rr))
        .filter((h): h is DNSRR_DS => h instanceof DNSRR_DS));
    const ksks = childZone.find_dnskeys(childName).filter((key) =>
        dses.some((ds) =>
            ds.key_tag === key.key_tag && ds.algorithm === key.algorithm &&
            sigs.take(1) && usable_ds(ds) && ds.verify_digest(key.get_ds_digest_data())));
    if (ksks.length > 0) return ksks;
    return { reason: `no DNSKEY at ${childName} matched a DS in parent`, code: ReasonCode.DSMismatch };
}

// without_sha1 returns dses without the DS records of digest type SHA-1
// when it has one of SHA-256 (RFC 4509 §3), or dses as it is. One of an
// algorithm this library does not implement does not count: without the
// others the delegation would be Insecure.
function without_sha1(dses: DNSRR_DS[]): DNSRR_DS[] {
    const has_sha256 = dses.some((ds) => ds.digest_type === DIGEST_SHA256 && verifiable_algorithm(ds.algorithm));
    return has_sha256 ? dses.filter((ds) => ds.digest_type !== DIGEST_SHA1) : dses;
}

// usable_ds reports whether the library implements both the algorithm
// and the digest type of ds. An unusable DS is left out of the key
// match (its digest type would throw in verify_digest).
function usable_ds(ds: DNSRR_DS): boolean {
    return verifiable_algorithm(ds.algorithm) && ds_digest_algorithm(ds.digest_type) !== null;
}

// ds_set_unusable reports whether every DS for childName in parentZone
// parses and none is usable. Such a delegation has no supported
// authentication path and is treated as if no DS existed: Insecure
// (RFC 4035 §5.2, RFC 6840 §5.2; UF-017). A usable DS keeps the usual
// DS / DNSKEY checks.
function ds_set_unusable(parentZone: DNSSecZone, childName: string): boolean {
    return parentZone.find_rrset(childName, TYPE_DS).every((rr) => {
        const h = parentZone.handler(rr);
        return h instanceof DNSRR_DS && !usable_ds(h);
    });
}

// Computes the DS digest from a candidate DNSKEY and compares it
// against an anchor record drawn from the configured trust-anchor
// set. The crypto algorithm comes from the anchor's digestType,
// matching the existing DS-digest path in dnssec_rr.ts.
function verify_anchor_digest(key: DNSKey, anchor: { digestType: number; digest: Uint8Array }): boolean {
    const algo = ds_digest_algorithm(anchor.digestType);
    if (!algo) return false;
    const computed = crypto.createHash(algo).update(Buffer.from(key.get_ds_digest_data())).digest();
    return computed.equals(anchor.digest);
}

function ds_digest_algorithm(digestType: number): string | null {
    switch (digestType) {
        case DIGEST_SHA1:   return 'sha1';
        case DIGEST_SHA256: return 'sha256';
        case DIGEST_SHA384: return 'sha384';
        default: return null;
    }
}

// below_dname reports whether z holds a DNAME at a proper ancestor of
// name. Whether it verifies is left to leaf resolution: skipping a
// no-DS proof can only make the verdict stricter.
function below_dname(z: DNSSecZone, name: string): boolean {
    return ancestors_of(name).some((anc) =>
        !equal_canonical_names(anc, name) && z.find_rrset(anc, TYPE_DNAME).length > 0);
}

