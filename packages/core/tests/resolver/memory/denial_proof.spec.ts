// What an authentic NSEC or NSEC3 record proves, and what it does not
// (RFC 4035 §5.4, RFC 5155 §8, RFC 6840 §4).
// Ports dnsdata-go `resolver/memory/denial_proof_test.go`.

import { ResolverResponse } from '../../../src/resolver/response';
import { Resolver } from '../../../src/verifier/resolver';
import {
    DENIAL_KINDS, MODES, NSEC3_KIND, NSEC_KIND, REJECTED, T, build_denial_zones, denials, outcome, run_script, validate,
} from './denial_helpers';

const SECURE = 'secure';
const NODATA = 'secure-nodata';
const NXDOMAIN = 'secure-nxdomain';
const UNPROVEN = 'indeterminate';
const NO_DS = 'insecure no-ds ';
const OPT_OUT = 'insecure opt-out ';
const DS_AT_CHILD = 'bogus no-rrsig child.test.';

// [qname, qtype, outcome with NSEC, NSEC3, NSEC3 Opt-Out, and with
// cutDiscovery 'signer' where it differs]. Under Opt-Out a name whose
// next closer name is only covered is Insecure (RFC 5155 §9.2).
const HONEST: ReadonlyArray<readonly [string, string, string, string, string, string?]> = [
    ['www.test.', 'A', SECURE, SECURE, SECURE],
    ['www.test.', 'TXT', NODATA, NODATA, NODATA],
    ['www.test.', 'DS', NODATA, NODATA, NODATA],
    ['nope.test.', 'A', NXDOMAIN, NXDOMAIN, OPT_OUT + 'nope.test.'],
    ['a.nope.test.', 'A', NXDOMAIN, NXDOMAIN, OPT_OUT + 'nope.test.'],
    ['nope.test.', 'DS', NXDOMAIN, NXDOMAIN, OPT_OUT + 'nope.test.'],
    ['a.www.test.', 'A', NXDOMAIN, NXDOMAIN, OPT_OUT + 'a.www.test.'],
    // Empty non-terminals.
    ['ent.test.', 'A', NODATA, NODATA, NODATA],
    ['ent.test.', 'DS', NODATA, NODATA, NODATA],
    ['x.ent.test.', 'A', SECURE, SECURE, SECURE],
    ['y.ent.test.', 'A', NXDOMAIN, NXDOMAIN, OPT_OUT + 'y.ent.test.'],
    ['deep.test.', 'A', NODATA, NODATA, NODATA],
    ['vent.test.', 'A', NODATA, NODATA, OPT_OUT + 'vent.test.'],
    ['y.vent.test.', 'A', NXDOMAIN, NXDOMAIN, OPT_OUT + 'vent.test.'],
    // Wildcards.
    ['w.test.', 'A', NODATA, NODATA, NODATA],
    ['q.w.test.', 'A', SECURE, SECURE, OPT_OUT + 'q.w.test.'],
    ['r.q.w.test.', 'A', SECURE, SECURE, OPT_OUT + 'q.w.test.'],
    ['q.w.test.', 'MX', NODATA, NODATA, OPT_OUT + 'q.w.test.'],
    ['q.w.test.', 'DS', NODATA, NODATA, OPT_OUT + 'q.w.test.'],
    ['*.w.test.', 'A', SECURE, SECURE, SECURE],
    ['*.w.test.', 'MX', NODATA, NODATA, NODATA],
    ['a.www.w.test.', 'A', NXDOMAIN, NXDOMAIN, OPT_OUT + 'a.www.w.test.'],
    ['q.wc.test.', 'A', SECURE, SECURE, OPT_OUT + 'q.wc.test.'],
    ['r.q.wc.test.', 'A', SECURE, SECURE, OPT_OUT + 'q.wc.test.'],
    ['q.wc.test.', 'MX', NODATA, NODATA, OPT_OUT + 'q.wc.test.'],
    // Aliases.
    ['d.test.', 'A', NODATA, NODATA, NODATA],
    ['d.test.', 'DNAME', SECURE, SECURE, SECURE],
    ['www.d.test.', 'A', SECURE, SECURE, SECURE],
    ['www.d.test.', 'MX', NODATA, NODATA, NODATA],
    ['nope.d.test.', 'A', NXDOMAIN, NXDOMAIN, OPT_OUT + 'nope.child.test.'],
    ['al.test.', 'A', SECURE, SECURE, SECURE],
    ['ad.test.', 'A', SECURE, SECURE, SECURE],
    ['au.test.', 'A', NO_DS + 'u.test.', NO_DS + 'u.test.', OPT_OUT + 'u.test.'],
    // Signed delegations.
    ['child.test.', 'A', SECURE, SECURE, SECURE],
    ['child.test.', 'NS', SECURE, SECURE, SECURE],
    ['child.test.', 'MX', NODATA, NODATA, NODATA],
    ['child.test.', 'DS', DS_AT_CHILD, DS_AT_CHILD, DS_AT_CHILD, SECURE],
    ['www.child.test.', 'A', SECURE, SECURE, SECURE],
    ['www.child.test.', 'MX', NODATA, NODATA, NODATA],
    ['nope.child.test.', 'A', NXDOMAIN, NXDOMAIN, OPT_OUT + 'nope.child.test.'],
    ['www.s.deep.test.', 'A', SECURE, SECURE, SECURE],
    ['nope.s.deep.test.', 'A', NXDOMAIN, NXDOMAIN, OPT_OUT + 'nope.s.deep.test.'],
    // Unsigned delegations.
    ['u.test.', 'A', NO_DS + 'u.test.', NO_DS + 'u.test.', OPT_OUT + 'u.test.'],
    ['u.test.', 'NS', NO_DS + 'u.test.', NO_DS + 'u.test.', OPT_OUT + 'u.test.'],
    ['u.test.', 'DS', NO_DS + 'u.test.', NO_DS + 'u.test.', OPT_OUT + 'u.test.'],
    ['a.b.u.test.', 'A', NO_DS + 'u.test.', NO_DS + 'u.test.', OPT_OUT + 'u.test.'],
    ['v.vent.test.', 'A', NO_DS + 'v.vent.test.', NO_DS + 'v.vent.test.', OPT_OUT + 'vent.test.'],
    ['a.u.w.test.', 'A', NO_DS + 'u.w.test.', NO_DS + 'u.w.test.', OPT_OUT + 'u.w.test.'],
    ['a.sub.child.test.', 'A', NO_DS + 'sub.child.test.', NO_DS + 'sub.child.test.', OPT_OUT + 'sub.child.test.'],
    // The root and the names below it. With NSEC, a name whose closest
    // encloser is the root is not proven absent.
    ['.', 'NS', SECURE, SECURE, SECURE],
    ['.', 'MX', NODATA, NODATA, NODATA],
    ['.', 'DS', NODATA, NODATA, NODATA],
    ['test.', 'SOA', SECURE, SECURE, SECURE],
    ['test.', 'MX', NODATA, NODATA, NODATA],
    ['nope.', 'A', UNPROVEN, NXDOMAIN, OPT_OUT + 'nope.'],
    ['a.nope.', 'A', UNPROVEN, NXDOMAIN, OPT_OUT + 'nope.'],
    ['unsigned.', 'A', NO_DS + 'unsigned.', NO_DS + 'unsigned.', OPT_OUT + 'unsigned.'],
    ['www.unsigned.', 'A', NO_DS + 'unsigned.', NO_DS + 'unsigned.', OPT_OUT + 'unsigned.'],
];

describe.each(MODES)('denial proofs, cutDiscovery %s', (mode) => {
    describe.each(DENIAL_KINDS)('$name', (kind) => {
        const w = build_denial_zones(kind);
        const column = 2 + DENIAL_KINDS.indexOf(kind);

        const cases = HONEST.map((row): [string, string, string] => {
            const by_signer = mode === 'signer' ? row[5] : undefined;
            return [row[0], row[1], by_signer ?? row[column] ?? ''];
        });

        it.each(cases)('gives the outcome of the authority\'s answer for %s %s: %s', async (qname, qtype, want) => {
            expect(outcome(await validate(w, w.auth, mode, qname, qtype))).toBe(want);
        });

        // The record at a zone's own apex (SOA bit set) says nothing about
        // its DS, which is in the parent (RFC 4035 §5.2, RFC 5155 §8.9).
        // The first DS query, the walk's, is answered by the parent; with
        // 'signer' the answer itself is the one DS lookup.
        it('does not take the DS denial of the child\'s own zone', async () => {
            const apex = await w.auth.query('child.test.', T('MX'));
            let asked = mode === 'signer' ? 1 : 0;
            const resolver: Resolver = {
                query: async (name, qtype, signal): Promise<ResolverResponse> => {
                    if (name === 'child.test.' && qtype === T('DS') && ++asked > 1) return apex;
                    return w.auth.query(name, qtype, signal);
                },
            };
            expect(outcome(await validate(w, resolver, mode, 'child.test.', 'DS'))).toMatch(REJECTED);
        });
    });

    // The NSEC / NSEC3 of a delegation point or of a DNAME owner says
    // nothing about the names below it, nor, for a delegation, about the
    // types at it other than DS (RFC 6840 §4.1, RFC 5155 §8.3). Every
    // denial record of test. is presented for names that exist, with the
    // DS and DNAME answers left out.
    describe.each([NSEC_KIND, NSEC3_KIND])('$name of the parent', (kind) => {
        const w = build_denial_zones(kind);

        it.each([
            ['child.test.', 'A'], ['child.test.', 'NS'], ['www.child.test.', 'A'],
            ['s.deep.test.', 'A'], ['www.s.deep.test.', 'A'], ['www.d.test.', 'A'],
        ])('does not deny %s %s', async (qname, qtype) => {
            const res = await run_script(w, mode, { qname, qtype, records: denials(w), dsRecords: [] });
            expect(outcome(res)).toMatch(REJECTED);
        });
    });
});
