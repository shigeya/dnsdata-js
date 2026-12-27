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

// [qname, qtype, outcome with NSEC, NSEC3, NSEC3 Opt-Out], the same with
// either cutDiscovery. Under Opt-Out a name whose next closer name is only
// covered is Insecure (RFC 5155 §9.2).
const HONEST: ReadonlyArray<readonly [string, string, string, string, string]> = [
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
    // A wildcard that is an empty non-terminal exists (RFC 4592 §2.2.2), so
    // the names it applies to have no data but are not NXDOMAIN.
    ['q.we.test.', 'A', NODATA, NODATA, OPT_OUT + 'q.we.test.'],
    ['r.q.we.test.', 'A', NODATA, NODATA, OPT_OUT + 'q.we.test.'],
    ['*.we.test.', 'A', NODATA, NODATA, NODATA],
    ['s.*.we.test.', 'A', SECURE, SECURE, SECURE],
    ['r.*.we.test.', 'A', NXDOMAIN, NXDOMAIN, OPT_OUT + 'r.*.we.test.'],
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
    // The DS is data of the parent (RFC 4035 §2.4).
    ['child.test.', 'DS', SECURE, SECURE, SECURE],
    ['s.deep.test.', 'DS', SECURE, SECURE, SECURE],
    ['test.', 'DS', SECURE, SECURE, SECURE],
    // An RRSIG is not signed itself (RFC 4035 §2.2).
    ['www.test.', 'RRSIG', UNPROVEN, UNPROVEN, UNPROVEN],
    ['child.test.', 'RRSIG', UNPROVEN, UNPROVEN, UNPROVEN],
    ['www.child.test.', 'RRSIG', UNPROVEN, UNPROVEN, UNPROVEN],
    ['.', 'RRSIG', UNPROVEN, UNPROVEN, UNPROVEN],
    ['nope.test.', 'RRSIG', NXDOMAIN, NXDOMAIN, OPT_OUT + 'nope.test.'],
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
    // The root and the names below it, whose closest encloser it may be.
    ['.', 'NS', SECURE, SECURE, SECURE],
    ['.', 'MX', NODATA, NODATA, NODATA],
    ['.', 'DS', NODATA, NODATA, NODATA],
    ['test.', 'SOA', SECURE, SECURE, SECURE],
    ['test.', 'MX', NODATA, NODATA, NODATA],
    ['nope.', 'A', NXDOMAIN, NXDOMAIN, OPT_OUT + 'nope.'],
    ['a.nope.', 'A', NXDOMAIN, NXDOMAIN, OPT_OUT + 'nope.'],
    ['zz.', 'A', NXDOMAIN, NXDOMAIN, OPT_OUT + 'zz.'],
    ['nope.', 'DS', NXDOMAIN, NXDOMAIN, OPT_OUT + 'nope.'],
    ['unsigned.', 'A', NO_DS + 'unsigned.', NO_DS + 'unsigned.', OPT_OUT + 'unsigned.'],
    ['www.unsigned.', 'A', NO_DS + 'unsigned.', NO_DS + 'unsigned.', OPT_OUT + 'unsigned.'],
];

// Types of the range RFC 6895 §3.1 sets aside for QTYPEs and Meta-TYPEs,
// which a type bitmap never lists (RFC 4034 §4.1.2), and the types on
// either side of it.
const BELOW_META = 'TYPE127';
const FIRST_META = 'TYPE128';
const AXFR = 'TYPE252';
const ANY = 'TYPE255';
const ABOVE_META = 'TYPE256';

// meta_cases are [qname, qtype, outcome] for an answer that holds every
// denial record of test.
function meta_cases(opt_out: boolean): Array<[string, string, RegExp]> {
    const always: Array<[string, string, RegExp]> = [
        ['www.test.', BELOW_META, /^secure-nodata$/],
        ['www.test.', ABOVE_META, /^secure-nodata$/],
        ['ent.test.', ANY, /^secure-nodata$/],
        ['*.we.test.', ANY, /^secure-nodata$/],
    ];
    if (opt_out) {
        return [
            ...always,
            ['q.w.test.', ANY, /^(indeterminate$|bogus |insecure opt-out q\.w\.test\.$)/],
            ['nope.test.', ANY, /^insecure opt-out nope\.test\.$/],
        ];
    }
    return [
        ...always,
        ['q.w.test.', ANY, REJECTED],
        ['q.we.test.', ANY, /^secure-nodata$/],
        ['nope.test.', ANY, /^secure-nxdomain$/],
    ];
}

describe.each(MODES)('denial proofs, cutDiscovery %s', (mode) => {
    describe.each(DENIAL_KINDS)('$name', (kind) => {
        const w = build_denial_zones(kind);
        const column = 2 + DENIAL_KINDS.indexOf(kind);

        const cases = HONEST.map((row): [string, string, string] => [row[0], row[1], row[column]]);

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

        // A query for the CNAME at a name, or for a type that is next to
        // one (RFC 4035 §2.5), is about that name. When the answer lacks
        // the record, what the CNAME leads to says nothing about it.
        it.each(['CNAME', 'NSEC', 'RRSIG'])('does not follow the CNAME for al.test. %s', async (qtype) => {
            const honest = outcome(await validate(w, w.auth, mode, 'al.test.', qtype));
            for (const [what, records] of [['nothing', []], ['denials', denials(w)]] as const) {
                const got = outcome(await run_script(w, mode, { qname: 'al.test.', qtype, records }));
                if (got !== honest) expect([what, got]).toEqual([what, expect.stringMatching(REJECTED)]);
            }
        });

        it.each(['A', 'MX'])('follows the CNAME for al.test. %s', async (qtype) => {
            const res = await validate(w, w.auth, mode, 'al.test.', qtype);
            expect(res.aliases).toHaveLength(1);
        });

        // A record that shows which types are at a name does not show that
        // a query for * has no data there (RFC 6840 §4.2), be it alone or
        // next to every RRset of the name, which is what a server that
        // answers * gives.
        it.each(['www.test.', '*.w.test.', 'test.', 'www.child.test.'])(
            'does not deny a type no bitmap lists at %s', async (qname) => {
                const all = [...w.tld.all_records()].filter((rr) => rr.label === qname);
                for (const qtype of [FIRST_META, AXFR, ANY]) {
                    for (const records of [denials(w), [...all, ...denials(w)]]) {
                        const res = await run_script(w, mode, { qname, qtype, records });
                        expect([qtype, outcome(res)]).toEqual([qtype, expect.stringMatching(REJECTED)]);
                    }
                }
            });

        // That a name has no records at all, or does not exist, is still
        // proven, and so are the types on either side of the range.
        it.each(meta_cases(kind.optOut))('answers %s %s with every denial', async (qname, qtype, want) => {
            const res = await run_script(w, mode, { qname, qtype, records: denials(w) });
            expect(outcome(res)).toMatch(want);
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
