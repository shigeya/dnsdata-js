// A DS query answered with nothing, or with denial records that do not
// prove the DS absent, is taken as "no zone cut here" and the walk goes on
// in the parent. Whatever the answer then carries, the outcome is that of
// the authority's own answers or a rejection.
// Ports dnsdata-go `resolver/memory/denial_forged_test.go`.

import { Result } from '../../../src/verifier/result';
import { ResourceRecord } from '../../../src/zone/dns_zone';
import {
    DENIAL_KINDS, MODES, REJECTED, SignedTest, T, build_denial_zones, denials, outcome, relabelled, run_script, validate,
} from './denial_helpers';

const QUESTIONS: ReadonlyArray<readonly [string, string]> = [
    ['www.test.', 'A'], ['www.test.', 'TXT'], ['nope.test.', 'A'],
    ['ent.test.', 'A'], ['x.ent.test.', 'A'], ['deep.test.', 'A'],
    ['q.w.test.', 'A'], ['www.w.test.', 'A'], ['a.www.w.test.', 'A'],
    ['q.wc.test.', 'A'], ['al.test.', 'A'], ['ad.test.', 'A'],
    ['d.test.', 'A'], ['www.d.test.', 'A'], ['nope.d.test.', 'A'],
    ['child.test.', 'A'], ['child.test.', 'NS'], ['child.test.', 'MX'],
    ['www.child.test.', 'A'], ['www.child.test.', 'MX'], ['nope.child.test.', 'A'],
    ['a.sub.child.test.', 'A'], ['s.deep.test.', 'A'], ['www.s.deep.test.', 'A'],
    ['nope.s.deep.test.', 'A'], ['u.test.', 'A'], ['a.u.w.test.', 'A'],
    ['v.vent.test.', 'A'],
];

// with_values is outcome with the data of a Secure answer.
function with_values(res: Result): string {
    return [outcome(res), ...(res.answer?.records ?? []).map((rr) => rr.value)].join(' ');
}

// child_denials are denial records of child.test. as its answers carry
// them.
async function child_denials(w: SignedTest): Promise<ResourceRecord[]> {
    const names = ['child.test.', 'www.child.test.', 'nope.child.test.', 'a.sub.child.test.'];
    const answers = await Promise.all(names.map((name) => w.auth.query(name, T('MX'))));
    return answers.flatMap((resp) => [...resp.records]);
}

// answers_to lists what the answer to (qname, qtype) may carry.
async function answers_to(w: SignedTest, qname: string, qtype: string, parent: ResourceRecord[],
                          child: ResourceRecord[]): Promise<Array<[string, ResourceRecord[]]>> {
    const both = [...parent, ...child];
    const forged = [new ResourceRecord(qname, 60, 'IN', qtype, qtype === 'A' ? '203.0.113.66' : 'forged.test.')];
    const own = [...(await w.auth.query(qname, T(qtype))).records];
    const wild = relabelled(w, '*.w.test.', 'A', qname);
    const alias = relabelled(w, '*.wc.test.', 'CNAME', qname);
    return [
        ['own', own],
        ['own, denials', [...own, ...both]],
        ['denials', parent],
        ['child denials', child],
        ['forged', forged],
        ['forged, denials', [...forged, ...both]],
        ['wildcard, denials', [...wild.rrset, ...wild.sigs, ...both]],
        ['wildcard CNAME, denials', [...alias.rrset, ...alias.sigs, ...both]],
    ];
}

describe.each(MODES)('without DS answers, cutDiscovery %s', (mode) => {
    describe.each(DENIAL_KINDS)('$name', (kind) => {
        const w = build_denial_zones(kind);
        const parent = denials(w);

        it.each(QUESTIONS)('%s %s has its own outcome or none', async (qname, qtype) => {
            const child = await child_denials(w);
            const want = with_values(await validate(w, w.auth, mode, qname, qtype));
            const failures: string[] = [];
            for (const [what, records] of await answers_to(w, qname, qtype, parent, child)) {
                for (const dsRecords of [[], [...parent, ...child]]) {
                    const got = with_values(await run_script(w, mode, { qname, qtype, records, dsRecords }));
                    const both_insecure = got.startsWith('insecure ') && want.startsWith('insecure ');
                    if (got === want || REJECTED.test(got) || both_insecure) continue;
                    failures.push(`${what}, ${dsRecords.length} DS records: ${got}, want ${want}`);
                }
            }
            expect(failures).toEqual([]);
        });
    });
});
