// Zone-cut discovery from RRSIG signer names (dnsdata-go UP-026).
//
// Ports dnsdata-go `verifier/cut.go`.

import { ResourceRecord } from '../zone/dns_zone';
import { RRSig } from '../dnssec/rrsig';
import { StringToRRType } from '../types/dns_type_table';
import { equal_canonical_names } from '../dnssec/dnssec_util';
import { ancestors_of } from './leaf_negative';
import { Result } from './result';
import { type Verifier, normalize_qname } from './verifier';

const TYPE_CNAME = StringToRRType('CNAME');
const TYPE_DNAME = StringToRRType('DNAME');
const TYPE_DS    = StringToRRType('DS');
const TYPE_RRSIG = StringToRRType('RRSIG');
const TYPE_SOA   = StringToRRType('SOA');

// CutDiscovery selects how validate() finds the zone cuts between the
// root and the query name (VerifierOptions.cutDiscovery).
//
// 'label', the default, asks for the DS of every name from the top label
// down to the query name, and treats a name without DS (and without a
// proof that a delegation there is insecure) as no cut.
//
// 'signer' first asks for the answer, takes the zone that signed it from
// its RRSIG signer name, and climbs to the root through the signer names
// of the DS RRsets, so it asks for the DS of the actual zone cuts only.
// The names found are only where to look: the chain is then verified
// from the root down as with 'label', and the verdict and result.chain
// are the same but for two kinds of query. One of type DS at a signed
// delegation is Secure here and Bogus with 'label'. One of type RRSIG or
// * that a wildcard CNAME in an Opt-Out span answers is Insecure with
// 'label', and Bogus or Indeterminate here.
//
// When the answer or a DS RRset on the way gives no usable signer (an unsigned answer, which may lie below an insecure
// delegation, among others) it falls back to 'label' and emits
// StepKind.CutFallback. result.evidence then holds no denial records of
// the DS queries at names that are not cuts. Below the signer's zone, the
// names 'label' would ask the DS of are tested against the denial records
// the answer carried, so an Opt-Out span there still makes the verdict
// Insecure (RFC 5155 §9.2); such an Insecure result's evidence also holds
// the answer and its RRSIGs, which 'label' stops before asking for.
export type CutDiscovery = 'label' | 'signer';

// Reasons for falling back from 'signer' to 'label', the detail of a
// StepKind.CutFallback event.
export enum CutFallback {
    // The answer carries no RRSIG to take a signer from.
    Unsigned = 'unsigned',
    // The RRSIGs of the answer name more than one signer.
    SignerMismatch = 'signer-mismatch',
    // The signer is neither the query name nor one of its ancestors.
    SignerNotAncestor = 'signer-not-ancestor',
    // Climbing from the signer, a DS RRset is missing, has no RRSIG,
    // names more than one signer, or is signed by a zone that is not a
    // proper ancestor of its owner.
    DSChain = 'ds-chain',
    // The climb took more steps than the query name has labels.
    Depth = 'depth',
}

// LookupMemo holds the records of the lookups made during one validate()
// call, so that a name asked for while finding the cuts is not asked for
// again when the chain is verified. Unlike a Cache it lives only for the
// call. It is used with 'signer' only.
type LookupMemo = Map<string, ResourceRecord[]>;

// The memo of each validate() call in progress, keyed by the Result it
// builds, so that it stays out of the Result itself (and its JSON).
const memos = new WeakMap<Result, LookupMemo>();

// start_memo gives result a memo for the call.
export function start_memo(result: Result): void {
    memos.set(result, new Map());
}

// end_memo drops the memo of result.
export function end_memo(result: Result): void {
    memos.delete(result);
}

function memo_key(name: string, qtype: number): string {
    return `${normalize_qname(name)}/${qtype}`;
}

// recall returns the memoised records of a lookup, if any.
export function recall(result: Result, name: string, qtype: number): ResourceRecord[] | undefined {
    return memos.get(result)?.get(memo_key(name, qtype));
}

// remember adds the records of a lookup to the memo, when there is one.
export function remember(result: Result, name: string, qtype: number, records: ResourceRecord[]): void {
    memos.get(result)?.set(memo_key(name, qtype), records);
}

// Fetch returns the records of one lookup without placing them in a zone.
export type Fetch = (name: string, qtype: number) => Promise<ResourceRecord[]>;

// discover_cuts finds the zone cuts above qname from signer names: the
// signer S of the answer to (qname, qtype), then the signer of the DS
// RRset of each zone found, up to the root. It returns them from the top
// down, without the root, or the reason to fall back. Nothing here is
// trusted: the records go to the call's memo only, and are verified when
// the chain is walked.
export async function discover_cuts(v: Verifier, qname: string, qtype: number,
                                    fetch: Fetch): Promise<{ cuts: string[] } | { fallback: CutFallback }> {
    const answer = await fetch(qname, qtype);
    const signed = answer_signer(v, answer, qname, qtype);
    if ('fallback' in signed) return signed;
    const signer = signed.signer;
    if (!ancestors_of(qname).some((a) => equal_canonical_names(a, signer))) {
        return { fallback: CutFallback.SignerNotAncestor };
    }
    const maxSteps = ancestors_of(qname).length;
    const upward: string[] = [];
    for (let name = signer; name !== '.';) {
        if (upward.length >= maxSteps) return { fallback: CutFallback.Depth };
        upward.push(name);
        const ds = await fetch(name, TYPE_DS);
        const parent = ds_signer(v, ds, name);
        if (parent === null) return { fallback: CutFallback.DSChain };
        name = parent;
    }
    return { cuts: upward.reverse() };
}

type SigMatch = (rr: ResourceRecord, s: RRSig) => boolean;

// answer_signer returns the one signer of the RRSIGs that cover the
// answer to (qname, qtype): those over the qtype RRset at qname; else
// over a CNAME at qname; else over a DNAME at a proper ancestor of qname
// (the CNAME synthesised from it has none); else, for a negative answer,
// over the SOA, signed by the SOA's own zone. RRSIGs over other owners'
// records, such as the target RRset a recursive resolver adds after an
// alias, are not looked at. Neither are the RRSIGs of NSEC / NSEC3
// records: a referral carries the parent's NSEC (with no SOA), and taking
// its signer would end the walk above the cut.
function answer_signer(v: Verifier, records: ResourceRecord[], qname: string,
                       qtype: number): { signer: string } | { fallback: CutFallback } {
    const sigs = rrsigs_of(v, records);
    const ancestors = ancestors_of(qname).slice(1);
    const matchers: SigMatch[] = [
        (rr, s) => s.type_covered === qtype && equal_canonical_names(rr.label, qname),
        (rr, s) => s.type_covered === TYPE_CNAME && equal_canonical_names(rr.label, qname),
        (rr, s) => s.type_covered === TYPE_DNAME && ancestors.some((a) => equal_canonical_names(a, rr.label)),
        (rr, s) => s.type_covered === TYPE_SOA && equal_canonical_names(rr.label, s.signer),
    ];
    for (const match of matchers) {
        const signers = signers_where(sigs, match);
        if (signers.length === 1) return { signer: signers[0] };
        if (signers.length > 1) return { fallback: CutFallback.SignerMismatch };
    }
    return { fallback: CutFallback.Unsigned };
}

// ds_signer returns the zone that signed the DS RRset of name in records,
// when there is a DS, every RRSIG over it names the same signer, and that
// signer is a proper ancestor of name; null otherwise.
function ds_signer(v: Verifier, records: ResourceRecord[], name: string): string | null {
    const hasDS = records.some((rr) => rr.type === TYPE_DS && equal_canonical_names(rr.label, name));
    if (!hasDS) return null;
    const signers = signers_where(rrsigs_of(v, records),
        (rr, s) => s.type_covered === TYPE_DS && equal_canonical_names(rr.label, name));
    if (signers.length !== 1) return null;
    const parent = signers[0];
    const isProper = ancestors_of(name).slice(1).some((a) => equal_canonical_names(a, parent));
    return isProper ? parent : null;
}

interface SignedRR {
    rr: ResourceRecord;
    sig: RRSig;
}

// rrsigs_of returns the RRSIG records of records that parse.
function rrsigs_of(v: Verifier, records: ResourceRecord[]): SignedRR[] {
    const out: SignedRR[] = [];
    for (const rr of records) {
        if (rr.type !== TYPE_RRSIG) continue;
        let handler: unknown = null;
        try {
            handler = rr.get_handler(v.registry);
        } catch {
            handler = null;
        }
        if (handler instanceof RRSig) out.push({ rr, sig: handler });
    }
    return out;
}

// signers_where returns the distinct signer names (normalised) of the
// RRSIGs that match, in the order first seen.
function signers_where(sigs: SignedRR[], match: SigMatch): string[] {
    const out: string[] = [];
    for (const s of sigs) {
        if (!match(s.rr, s.sig)) continue;
        const name = normalize_qname(s.sig.signer);
        if (!out.includes(name)) out.push(name);
    }
    return out;
}
