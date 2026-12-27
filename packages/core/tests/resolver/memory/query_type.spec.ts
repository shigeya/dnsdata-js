// Queries of the types that are about the queried name itself: CNAME, the
// types next to a CNAME, *, and NSEC at a zone cut; and records with odd
// owner names in an answer. Ports dnsdata-go
// `resolver/memory/query_type_test.go`.

import { ResolverResponse } from '../../../src/resolver/response';
import { Resolver } from '../../../src/verifier/resolver';
import { Verdict } from '../../../src/verifier/verdict';
import { ResourceRecord } from '../../../src/zone/dns_zone';
import {
    DENIAL_KINDS, MODES, NSEC_KIND, OPT_OUT_KIND, Script, T, build_denial_zones, denials, outcome, run_script, validate,
} from './denial_helpers';

const ANY = 'TYPE255';
const AXFR = 'TYPE252';
const FIRST_META = 'TYPE128';

// without answers as a does, leaving out the records drop selects.
function without(a: Resolver, drop: (rr: ResourceRecord) => boolean): Resolver {
    return {
        async query(name: string, qtype: number): Promise<ResolverResponse> {
            const resp = await a.query(name, qtype);
            return { ...resp, records: [...resp.records].filter((rr) => !drop(rr)) };
        },
    };
}

describe.each(DENIAL_KINDS)('query types with $name', (kind) => {
    const w = build_denial_zones(kind);
    const nsec = kind.nsec3 ? 'secure-nodata' : 'secure';
    const wild_nsec = kind.optOut ? 'insecure opt-out q.wc.test.' : nsec;

    describe.each(MODES)('cuts by %s', (mode) => {
        // At the owner of a CNAME, a query for * is not restarted at the
        // target (RFC 1034 §3.6.2), and one for a type that is next to a
        // CNAME (RFC 4035 §2.5) is answered from the type bitmap.
        it.each([
            ['al.test.', 'CNAME', 'secure', 0],
            ['al.test.', 'NSEC', nsec, 0],
            ['q.wc.test.', 'NSEC', wild_nsec, 0],
            ['al.test.', ANY, 'indeterminate', 0],
            ['an.test.', ANY, 'indeterminate', 0],
            ['an.test.', FIRST_META, 'indeterminate', 0],
            ['an.test.', 'CNAME', 'secure', 0],
            ['al.test.', 'A', 'secure', 1],
        ])('answers %s %s at the owner of the CNAME: %s, %d aliases', async (qname, qtype, want, aliases) => {
            const res = await validate(w, w.auth, mode, qname, qtype);
            expect([outcome(res), res.aliases?.length ?? 0]).toEqual([want, aliases]);
        });

        // A name below a DNAME has a CNAME, the synthesised one (RFC 6672
        // §3.1), so a query for the CNAME is not about the DNAME's target,
        // and nothing there denies it. The synthesised CNAME has no RRSIG,
        // so it is not Secure either.
        it.each(['www.d.test.', 'nope.d.test.'])('does not follow the DNAME for %s CNAME', async (qname) => {
            const no_cname = without(w.auth, (rr) => rr.type === T('CNAME') && rr.label === qname);
            for (const resolver of [w.auth, no_cname]) {
                const res = await validate(w, resolver, mode, qname, 'CNAME');
                expect([outcome(res), res.aliases?.length ?? 0]).toEqual(['indeterminate', 0]);
            }
            const no_sigs = without(w.auth, (rr) => rr.type === T('RRSIG') && rr.label === 'd.test.');
            const res = await validate(w, no_sigs, mode, qname, 'CNAME');
            expect([res.verdict, res.reasonCode]).toEqual([Verdict.Bogus, 'no-rrsig']);
        });
    });
});

// The answer from a wildcard CNAME has the NSEC3 covering the next closer
// name, not the one matching the closest encloser (RFC 5155 §7.2.6), so a
// name in an Opt-Out span is found Insecure (§9.2) when the CNAME is verified
// as an expansion, and is Indeterminate for the types that are not decided
// from the CNAME. Both cut discoveries give the same Result.
describe('a wildcard CNAME under Opt-Out', () => {
    const w = build_denial_zones(OPT_OUT_KIND);
    const insecure = 'insecure opt-out q.wc.test.';

    it.each([
        ['A', insecure], ['MX', insecure], ['DS', insecure],
        ['RRSIG', 'indeterminate'], [ANY, 'indeterminate'], [AXFR, 'indeterminate'],
    ])('decides %s: %s', async (qtype, want) => {
        for (const qname of ['q.wc.test.', 'r.q.wc.test.']) {
            const by_label = await validate(w, w.auth, 'label', qname, qtype);
            const by_signer = await validate(w, w.auth, 'signer', qname, qtype);
            expect([qname, outcome(by_label)]).toEqual([qname, want]);
            expect({ ...by_signer, evidence: null }).toEqual({ ...by_label, evidence: null });
        }
    });
});

// A server of both zones may answer a query for the NSEC at a zone cut
// with the parent's record, the child's, or both (RFC 4035 §3). The
// parent's does not list the types at the name, so it is not the Secure
// answer.
describe.each(MODES)('the NSEC at a zone cut, cuts by %s', (mode) => {
    const w = build_denial_zones(NSEC_KIND);

    it('takes the record of the child', async () => {
        expect(outcome(await validate(w, w.auth, mode, 'child.test.', 'NSEC'))).toBe('secure');
    });

    it.each([
        ['child.test.', 'the parent\'s record', 'indeterminate'],
        ['child.test.', 'both records', 'indeterminate'],
        ['u.test.', 'the parent\'s record', 'insecure no-ds u.test.'],
    ])('does not take %s with %s as the answer', async (qname, what, want) => {
        const parents = denials(w).filter((rr) => rr.label === qname);
        const childs = what === 'both records' ? (await w.auth.query(qname, T('NSEC'))).records : [];
        const script: Script = { qname, qtype: 'NSEC', records: [...childs, ...parents] };
        expect(outcome(await run_script(w, mode, script))).toBe(want);
        // Without the DS answers the walk stays in the parent.
        expect([want, 'indeterminate']).toContain(outcome(await run_script(w, mode, { ...script, dsRecords: [] })));
    });
});

// Evidence is keyed by owner names, which can be those of the members of
// every object.
it.each(['constructor', 'toString', '__proto__'])('keeps the evidence of a record owned by %s', async (owner) => {
    const w = build_denial_zones(NSEC_KIND);
    const honest = (await w.auth.query('www.test.', T('A'))).records;
    const extra = new ResourceRecord(owner, 60, 'IN', 'DS', '1 13 2 00');
    const res = await run_script(w, 'label', { qname: 'www.test.', qtype: 'A', records: [...honest, extra] });
    expect(res.verdict).toBe(Verdict.Secure);
    expect(Object.entries(res.evidence.dses)).toContainEqual([owner, ['1 13 2 00']]);
});
