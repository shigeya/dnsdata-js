// The NSEC3 iteration count above which the verifier does not use a record.
// Ports dnsdata-go `resolver/memory/nsec3_iterations_test.go`. (That the
// limit itself is still used is in hierarchy.spec.ts.)

import { Verdict } from '../../../src/verifier/verdict';
import { ResourceRecord } from '../../../src/zone/dns_zone';
import { MODES, T } from './denial_helpers';
import { Hierarchy, buildHierarchy, newAuthority } from './helpers';
import { limit_verifier } from './limit_helpers';
import { Edits, of_type } from './record_helpers';

// The largest NSEC3 iteration count the verifier uses.
const MAX_ITERATIONS = 50;

describe.each(MODES)('NSEC3 iterations, cutDiscovery %s', (mode) => {
    // Above the limit an NSEC3 proves nothing: what needs a denial is not
    // Secure and not Insecure, and an answer that needs none stays Secure.
    describe.each([MAX_ITERATIONS + 1, 1000])('%d', (iterations) => {
        const v = limit_verifier(buildHierarchy({ iterations }), [], mode);

        it.each([
            ['positive answer', 'www.example.test.', 'A', Verdict.Secure],
            ['CNAME followed', 'alias.example.test.', 'A', Verdict.Secure],
            ['name does not exist', 'nope.example.test.', 'A', Verdict.Indeterminate],
            ['type does not exist', 'www.example.test.', 'MX', Verdict.Indeterminate],
            ['wildcard expansion', 'x.wild.example.test.', 'A', Verdict.Bogus],
            ['unsigned delegation', 'www.insecure.test.', 'A', Verdict.Indeterminate],
        ])('%s', async (_name, qname, type, want) => {
            expect((await v.validate(qname, T(type))).verdict).toBe(want);
        });
    });

    // An answer can have NSEC3s above the limit next to others. Those above
    // take no part: they neither spoil a proof of the others nor complete
    // one.
    it('above the limit next to others', async () => {
        const qname = 'nope.example.test.';
        const denial = async (h: Hierarchy): Promise<ResourceRecord[]> =>
            (await newAuthority(h, h.leaf).query(qname, T('A'))).records;
        const h = buildHierarchy({ iterations: MAX_ITERATIONS });
        const usable = await denial(h);
        const above = await denial(buildHierarchy({ iterations: MAX_ITERATIONS + 1 }));
        // The label walk asks for the DS too, and gets a denial.
        const answer = (records: ResourceRecord[]): Edits => [[qname, 'A', () => records], [qname, 'DS', () => []]];
        const verdict = async (records: ResourceRecord[]): Promise<Verdict> =>
            (await limit_verifier(h, answer(records), mode).validate(qname, T('A'))).verdict;

        expect(await verdict([...above, ...usable])).toBe(Verdict.SecureNXDomain);
        expect(await verdict([...usable, ...above])).toBe(Verdict.SecureNXDomain);
        const owners = of_type(usable, 'NSEC3').map((rr) => rr.label);
        expect(owners.length).toBeGreaterThan(0);
        for (const owner of owners) {
            const others = usable.filter((rr) => rr.label !== owner);
            expect([owner, await verdict([...above, ...others])]).toEqual([owner, Verdict.Indeterminate]);
        }
    });
});
