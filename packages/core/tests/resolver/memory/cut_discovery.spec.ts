// dnsdata-go UP-026: cutDiscovery 'signer' against the in-memory
// hierarchy. Ports dnsdata-go `resolver/memory/cut_discovery_test.go`.

import * as signer from '../../../src/dnssec/signer';
import { StringToRRType } from '../../../src/types/dns_type_table';
import { ResolverResponse } from '../../../src/resolver/response';
import { Resolver } from '../../../src/verifier/resolver';
import { Evidence, Result } from '../../../src/verifier/result';
import { StepEvent, StepKind } from '../../../src/verifier/events';
import { CutDiscovery, CutFallback } from '../../../src/verifier/cut';
import { Verdict } from '../../../src/verifier/verdict';
import { Verifier } from '../../../src/verifier/verifier';
import { ResourceRecord } from '../../../src/zone/dns_zone';
import { Hierarchy, VERDICT_CASES, buildHierarchy, newAuthority, now } from './helpers';

const T = (name: string): number => StringToRRType(name);
const TYPE_DS = T('DS');
const TYPE_RRSIG = T('RRSIG');

// Recording counts the queries the verifier makes of the authority.
class Recording implements Resolver {
    readonly lookups: string[] = [];
    constructor(private readonly inner: Resolver) {}
    query(name: string, qtype: number, signal?: AbortSignal): Promise<ResolverResponse> {
        this.lookups.push(`${name}/${qtype}`);
        return this.inner.query(name, qtype, signal);
    }
    // ds_names returns the names whose DS was asked for, in order.
    ds_names(): string[] {
        return this.lookups.filter((l) => l.endsWith(`/${TYPE_DS}`)).map((l) => l.slice(0, l.lastIndexOf('/')));
    }
}

interface CutRun {
    res: Result;
    rec: Recording;
    events: StepEvent[];
}

async function run_cuts(h: Hierarchy, inner: Resolver, mode: CutDiscovery, qname: string, qtype: number): Promise<CutRun> {
    const rec = new Recording(inner);
    const events: StepEvent[] = [];
    const v = new Verifier({
        resolver: rec, trustAnchors: signer.root_anchors(h.rootKSK), now: () => now,
        cutDiscovery: mode, onStep: (e) => events.push(e),
    });
    const res = await v.validate(qname, qtype);
    return { res, rec, events };
}

function fallbacks(r: CutRun): string[] {
    return r.events.filter((e) => e.kind === StepKind.CutFallback).map((e) => e.detail);
}

function expect_asked_once(r: CutRun): void {
    expect(r.rec.lookups.length).toBe(new Set(r.rec.lookups).size);
}

function without_evidence(res: Result): string {
    return JSON.stringify({ ...res, evidence: undefined });
}

// evidence_subset reports whether every value of sub is in sup, apart
// from the records at qname: 'signer' reads the answer before it finds
// an Opt-Out span below the signer's zone, where 'label' stops before
// asking for it.
function evidence_subset(sub: Evidence, sup: Evidence, qname: string): boolean {
    const within = (a: Record<string, string[]>, b: Record<string, string[]>): boolean =>
        Object.entries(a).every(([k, vs]) => k.startsWith(`${qname}/`) || vs.every((x) => (b[k] ?? []).includes(x)));
    return within(sub.dnskeys, sup.dnskeys) && within(sub.dses, sup.dses) && within(sub.rrsigs, sup.rrsigs);
}

describe.each([
    ['NSEC', undefined],
    ['NSEC3 RFC 9276', {}],
    ['NSEC3 salt+iterations', { iterations: 3, salt: new Uint8Array([0xab, 0xcd]) }],
    ['NSEC3 opt-out', { optOut: true }],
] as [string, signer.NSEC3Options | undefined][])('cutDiscovery signer, %s: same result as label', (_shape, nsec3) => {
    const h = buildHierarchy(nsec3);
    const a = newAuthority(h, h.leaf);

    it.each(VERDICT_CASES.map(([name, qname, qtype]) => [name, qname, qtype] as const))(
        '%s', async (_name, qname, qtype) => {
            const byLabel = await run_cuts(h, a, 'label', qname, qtype);
            const bySigner = await run_cuts(h, a, 'signer', qname, qtype);
            expect(without_evidence(bySigner.res)).toBe(without_evidence(byLabel.res));
            expect(evidence_subset(bySigner.res.evidence, byLabel.res.evidence, qname)).toBe(true);
            // At most the extra answer query of a fallback.
            expect(bySigner.rec.lookups.length).toBeLessThanOrEqual(byLabel.rec.lookups.length + 1);
            expect_asked_once(bySigner);
        });
});

describe('cutDiscovery signer', () => {
    const h = buildHierarchy();

    it('asks for the DS of the cuts only, from the bottom up', async () => {
        const a = newAuthority(h, h.leaf);
        const byLabel = await run_cuts(h, a, 'label', 'www.example.test.', T('A'));
        expect(byLabel.rec.ds_names()).toEqual(['test.', 'example.test.', 'www.example.test.']);

        const r = await run_cuts(h, a, 'signer', 'www.example.test.', T('A'));
        expect(r.rec.ds_names()).toEqual(['example.test.', 'test.']);
        // The root DNSKEY, then the answer.
        expect(r.rec.lookups[1]).toBe(`www.example.test./${T('A')}`);
        expect_asked_once(r);
        expect(fallbacks(r)).toEqual([]);
        expect(r.res.verdict).toBe(Verdict.Secure);
    });

    it.each([
        ['nope.example.test.', 'A'], ['www.example.test.', 'MX'], ['wild.example.test.', 'A'],
        ['nope.test.', 'A'], ['test.', 'MX'], ['alias.example.test.', 'A'], ['x.wild.example.test.', 'A'],
    ])('does not fall back for the signed answer %s/%s', async (qname, type) => {
        const r = await run_cuts(h, newAuthority(h, h.leaf), 'signer', qname, T(type));
        expect(fallbacks(r)).toEqual([]);
        for (const name of r.rec.ds_names()) expect(['test.', 'example.test.']).toContain(name);
    });

    it('falls back for an unsigned answer (a referral with no SOA)', async () => {
        const r = await run_cuts(h, newAuthority(h, h.leaf), 'signer', 'www.insecure.test.', T('A'));
        expect(fallbacks(r)).toEqual([CutFallback.Unsigned]);
        expect(r.res.verdict).toBe(Verdict.Insecure);
        expect(r.res.insecureAt).toBe('insecure.test.');
        expect_asked_once(r);
    });
});

// Rewriting changes the RRSIGs of the answers to (name, qtype): edit gets
// the fields of each RRSIG's presentation value and returns the RRSIGs to
// put in its place.
class Rewriting implements Resolver {
    constructor(private readonly inner: Resolver, private readonly name: string, private readonly qtype: number,
                private readonly edit: (fields: string[]) => string[][]) {}
    async query(name: string, qtype: number, signal?: AbortSignal): Promise<ResolverResponse> {
        const resp = await this.inner.query(name, qtype, signal);
        if (name !== this.name || qtype !== this.qtype) return resp;
        const records: ResourceRecord[] = [];
        for (const rr of resp.records) {
            if (rr.type !== TYPE_RRSIG) {
                records.push(rr);
                continue;
            }
            for (const fields of this.edit(rr.value.split(/\s+/))) {
                records.push(new ResourceRecord(rr.label, rr.ttl, rr.rrclass, rr.type, fields.join(' ')));
            }
        }
        return { ...resp, records };
    }
}

// RRSIG_SIGNER is the index of the signer name in an RRSIG's fields.
const RRSIG_SIGNER = 7;

function with_signer(fields: string[], signerName: string): string[] {
    return fields.map((f, i) => (i === RRSIG_SIGNER ? signerName : f));
}

describe('cutDiscovery signer: fallback reasons', () => {
    const h = buildHierarchy();

    it.each([
        ['signer not an ancestor', 'www.example.test.', 'A',
            (f: string[]) => [with_signer(f, 'other.test.')], CutFallback.SignerNotAncestor],
        ['two signers', 'www.example.test.', 'A',
            (f: string[]) => [f, with_signer(f, 'test.')], CutFallback.SignerMismatch],
        ['DS signed by its own zone', 'example.test.', 'DS',
            (f: string[]) => [with_signer(f, 'example.test.')], CutFallback.DSChain],
        ['DS without RRSIG', 'example.test.', 'DS',
            () => [], CutFallback.DSChain],
    ] as [string, string, string, (f: string[]) => string[][], CutFallback][])(
        '%s', async (_name, owner, type, edit, want) => {
            const inner = new Rewriting(newAuthority(h, h.leaf), owner, T(type), edit);
            const r = await run_cuts(h, inner, 'signer', 'www.example.test.', T('A'));
            const got = r.events.filter((e) => e.kind === StepKind.CutFallback).map((e) => `${e.zone} ${e.detail}`);
            expect(got).toEqual([`www.example.test. ${want}`]);
        });
});

describe('cutDiscovery option', () => {
    it('defaults to label and rejects other values', () => {
        const h = buildHierarchy();
        const resolver = new Recording(newAuthority(h, h.leaf));
        expect(new Verifier({ resolver }).cutDiscovery).toBe('label');
        expect(() => new Verifier({ resolver, cutDiscovery: 'zone' as CutDiscovery })).toThrow(/cutDiscovery/);
    });
});
