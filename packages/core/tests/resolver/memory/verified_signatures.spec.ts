// The signatures remembered change the time only: every validation has the
// same Result, whatever was validated before it.
// Ports dnsdata-go `resolver/memory/verified_signatures_test.go`.

import { DNSKey } from '../../../src/dnssec/dnssec_rr';
import * as signer from '../../../src/dnssec/signer';
import { VerifiedSignatures } from '../../../src/dnssec/verified_signatures';
import { new_authority, with_zone } from '../../../src/resolver/memory';
import { RRTypeName } from '../../../src/types/dns_type_table';
import { VerifierConfigError } from '../../../src/verifier/errors';
import { ReasonCode } from '../../../src/verifier/reason';
import { Verdict } from '../../../src/verifier/verdict';
import { Verifier, VerifierOptions } from '../../../src/verifier/verifier';
import { ResourceRecord } from '../../../src/zone/dns_zone';
import { DENIAL_KINDS, MODES, NSEC3_KIND, T } from './denial_helpers';
import { Hierarchy, VERDICT_CASES, expiration, fixedKey, inception, newAuthority, now, readZone, sign } from './helpers';
import { MAX_SIG_CHECKS, appending, build_go_hierarchy, expect_beyond_limit, limit_verifier, replacing } from './limit_helpers';
import { Edit, Edits, record, signed_by } from './record_helpers';

type Question = readonly [string, number];

const WWW = 'www.example.test.';

// result_text is all that validate() gives, as text.
async function result_text(v: Verifier, [name, qtype]: Question): Promise<string> {
    try {
        return JSON.stringify(await v.validate(name, qtype));
    } catch (e: unknown) {
        return `threw ${String(e)}`;
    }
}

// Those of VERDICT_CASES, and others whose verdict is decided in a way of
// its own.
const QUESTIONS: readonly Question[] = [
    ['example.test.', T('DS')], ['example.test.', T('DNSKEY')], ['.', T('DNSKEY')], [WWW, T('RRSIG')], [WWW, T('NSEC')],
    ['toroot.example.test.', T('A')], ['x.dn.example.test.', T('A')],
    ...VERDICT_CASES.map(([, qname, qtype]) => [qname, qtype] as const),
];

// changed_value is value with other figures, or another first letter when it
// has no 1, or a name when it has neither (the root).
function changed_value(value: string): string {
    if (value.includes('1')) return value.replace(/1/g, '2');
    if (!/[a-z]/i.test(value)) return 'changed.';
    return value.replace(/[a-z]/i, (letter) => (letter.toLowerCase() === 'a' ? 'b' : 'a'));
}

function changed(rr: ResourceRecord): ResourceRecord {
    const type = RRTypeName(rr.type);
    if (type !== 'RRSIG') return new ResourceRecord(rr.label, rr.ttl, 'IN', type, changed_value(rr.value));
    const fields = rr.value.split(' ');
    const signature = Buffer.from(fields[fields.length - 1], 'base64').map((octet, i) => (i === 5 ? octet ^ 1 : octet));
    return new ResourceRecord(rr.label, rr.ttl, 'IN', type,
        [...fields.slice(0, -1), Buffer.from(signature).toString('base64')].join(' '));
}

// tamperings are edits of an answer of n records: each record left out, and
// each changed, a signature in one bit and any other as changed_value does.
function tamperings(n: number): Array<readonly [string, Edit]> {
    return Array.from({ length: n }, (_, i) => i).flatMap((i) => [
        [`record ${i} left out`, (records: ResourceRecord[]) => records.filter((__, j) => j !== i)] as const,
        [`record ${i} changed`, (records: ResourceRecord[]) => records.map((rr, j) => (j === i ? changed(rr) : rr))] as const,
    ]);
}

let computed: jest.SpyInstance;
beforeEach(() => { computed = jest.spyOn(DNSKey.prototype, 'verify'); });
afterEach(() => { computed.mockRestore(); });

// One VerifiedSignatures is used for every question, in both orders and with
// both ways to find the zone cuts, and then for answers that were changed.
describe.each(DENIAL_KINDS)('the results are those without it, $name', ({ nsec3 }) => {
    it('whatever was validated before', async () => {
        const h = build_go_hierarchy(nsec3);
        const verifiedSignatures = new VerifiedSignatures();
        const failures: string[] = [];
        const compare = async (what: string, edits: Edits, mode: 'label' | 'signer', q: Question): Promise<void> => {
            const want = await result_text(limit_verifier(h, edits, mode), q);
            const got = await result_text(limit_verifier(h, edits, mode, { verifiedSignatures }), q);
            if (got !== want) failures.push(`${what}: ${q[0]} ${q[1]}:\n${got}\nwant\n${want}`);
        };
        for (const mode of MODES) {
            for (const q of [...QUESTIONS, ...[...QUESTIONS].reverse()]) await compare(mode, [], mode, q);
        }
        expect(verifiedSignatures.size).toBeGreaterThan(0);
        const auth = newAuthority(h, h.leaf);
        for (const q of QUESTIONS) {
            for (const [name, type] of [[q[0], RRTypeName(q[1])], ['example.test.', 'DS'], ['example.test.', 'DNSKEY'], ['.', 'DNSKEY']]) {
                const { records } = await auth.query(name, T(type));
                expect(records.filter((rr) => changed(rr).value === rr.value)).toEqual([]);
                for (const [what, edit] of tamperings(records.length)) {
                    for (const mode of MODES) await compare(`${mode}, ${name} ${type} ${what}`, [[name, type, edit]], mode, q);
                }
            }
        }
        expect(failures).toEqual([]);
    }, 120_000);
});

describe.each(MODES)('signatures remembered, cutDiscovery %s', (mode) => {
    const h = build_go_hierarchy();

    // Each signature that a validation needs is remembered, those of every
    // zone, and none is computed by the same validation again.
    it.each([
        ['the DNSKEYs of three zones, two DS, and the answer', h, WWW, 6],
        ['and the CNAME, and the A record of the target', h, 'alias.example.test.', 7],
        ['and the SOA and two NSEC for the answer', h, 'nope.example.test.', 8],
        ['and the SOA and three NSEC3', build_go_hierarchy(NSEC3_KIND.nsec3), 'nope.example.test.', 9],
        ['and an NSEC beside the answer', h, 'x.wild.example.test.', 7],
    ])('%s', async (_, hierarchy, qname, want) => {
        const verifiedSignatures = new VerifiedSignatures();
        const run = async (name: string): Promise<number[]> => {
            computed.mockClear();
            // A new Verifier each time: what is remembered is not in it.
            await result_text(limit_verifier(hierarchy, [], mode, { verifiedSignatures }), [name, T('A')]);
            return [verifiedSignatures.size, computed.mock.calls.length];
        };
        expect(await run(qname)).toEqual([want, want]);
        expect(await run(qname)).toEqual([want, 0]);
        // Another name of the zone has one signature of its own, and that of
        // its NSEC3 when its DS is asked for.
        const own = hierarchy !== h && mode === 'label' ? 2 : 1;
        expect(await run('ns1.example.test.')).toEqual([want + own, own]);
    });

    it('are held to the clock at each validation', async () => {
        let clock = now;
        const v = limit_verifier(h, [], mode, { now: () => clock, verifiedSignatures: new VerifiedSignatures() });
        const at = async (time: number): Promise<unknown[]> => {
            clock = new Date(time);
            const { verdict, reasonCode } = await v.validate(WWW, T('A'));
            return [verdict, reasonCode];
        };
        expect(await at(now.getTime())).toEqual([Verdict.Secure, undefined]);
        expect(await at(expiration.getTime() + 1000)).toEqual([Verdict.Bogus, ReasonCode.SigExpired]);
        expect(await at(inception.getTime() - 1000)).toEqual([Verdict.Bogus, ReasonCode.SigNotYetValid]);
        expect(await at(expiration.getTime())).toEqual([Verdict.Secure, undefined]);
    });

    // The DS and the trust anchor decide which keys count, with every
    // signature by the other keys remembered.
    it('do not stand for the match of the keys', async () => {
        const opts = { verifiedSignatures: new VerifiedSignatures() };
        const outsider = (apex: string): signer.Key => fixedKey(apex, 'identity-outsider', signer.FlagsKSK);
        const ds = record('example.test.', 'DS', outsider('example.test.').ds(signer.DigestSHA256));
        const other_ds: Edits = [['example.test.', 'DS',
            replacing([ds, signed_by(fixedKey('test.', 'test-ksk', signer.FlagsKSK), 'test.', [ds])])]];
        const other_root: Hierarchy = { ...h, rootKSK: outsider('.') };
        const outcome = async (v: Verifier): Promise<unknown[]> => {
            const { verdict, reasonCode } = await v.validate(WWW, T('A'));
            return [verdict, reasonCode];
        };
        for (const _ of [1, 2]) {
            expect(await outcome(limit_verifier(h, [], mode, opts))).toEqual([Verdict.Secure, undefined]);
            expect(await outcome(limit_verifier(h, other_ds, mode, opts))).toEqual([Verdict.Bogus, ReasonCode.DSMismatch]);
            expect(await outcome(limit_verifier(other_root, [], mode, opts))).toEqual([Verdict.Bogus, ReasonCode.TrustAnchorMismatch]);
        }
    });

    // A signature remembered counts as one that is computed. Otherwise the
    // verdict near the limit would depend on what was validated before.
    it('count toward the limit', async () => {
        const own = 9; // the checks made without the signatures added
        const most = MAX_SIG_CHECKS - own;
        const a = record(WWW, 'A', '192.0.2.10');
        const zsk = h.leafKeys[1];
        const good = Array.from({ length: most + 1 }, () => signed_by(zsk, 'example.test.', [a]));
        const verifiedSignatures = new VerifiedSignatures();
        const run = (added: number, opts: Partial<VerifierOptions>) =>
            limit_verifier(h, [[WWW, 'A', appending(good.slice(0, added))]], mode, opts).validate(WWW, T('A'));
        for (const opts of [{}, { verifiedSignatures }, { verifiedSignatures }]) {
            expect((await run(most, opts)).verdict).toBe(Verdict.Secure);
            expect_beyond_limit(await run(most + 1, opts));
        }
        expect(verifiedSignatures.size).toBe(6 + most);
    }, 60_000);

    it('may be shared by validations in progress at one time', async () => {
        const want = await Promise.all(QUESTIONS.map((q) => result_text(limit_verifier(h, [], mode), q)));
        const verifiedSignatures = new VerifiedSignatures();
        const v = limit_verifier(h, [], mode, { verifiedSignatures });
        expect(await Promise.all(QUESTIONS.map((q) => result_text(v, q)))).toEqual(want);
    });
});

// A signature by a child zone's key over a name in the parent is sound, but
// not one the child can make (UF-020). It stays rejected with the signatures
// of the child remembered.
describe.each(MODES)('a child\'s signature above its zone, cutDiscovery %s', (mode) => {
    const [rootKSK, tldKSK, childKSK] = [['.', 'root-ksk'], ['test.', 'contain-test-ksk'], ['a.test.', 'contain-child-ksk']]
        .map(([apex, seed]) => fixedKey(apex, seed, signer.FlagsKSK));
    const zone_of = (apex: string, key: signer.Key, text: string) =>
        with_zone(apex, sign(readZone(text), apex, [key], inception, expiration));
    const auth = new_authority(
        zone_of('.', rootKSK, `. 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
test. 86400 NS ns.test.
test. 86400 DS ${tldKSK.ds(signer.DigestSHA256)}
`),
        zone_of('test.', tldKSK, `$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
ns A 192.0.2.53
real A 192.0.2.30
a NS ns.a.test.
a DS ${childKSK.ds(signer.DigestSHA256)}
ns.a A 192.0.2.55
`),
        zone_of('a.test.', childKSK, `$ORIGIN a.test.
$TTL 3600
@ SOA ns.a.test. hostmaster.a.test. 1 7200 3600 1209600 300
@ NS ns.a.test.
ns A 192.0.2.55
www A 192.0.2.40
`));

    it.each(['n.test.', 'real.test.'])('stays rejected: %s', async (qname) => {
        const forged = record(qname, 'A', '203.0.113.66');
        const forged_sig = signed_by(childKSK, 'a.test.', [forged]);
        const child_keys = (await auth.query('a.test.', T('DNSKEY'))).records;
        const resolver = {
            query: async (name: string, qtype: number) => {
                const resp = await auth.query(name, qtype);
                if (name !== qname || qtype !== T('A')) return resp;
                return { ...resp, rcode: 0, records: [...resp.records, forged, forged_sig, ...child_keys] };
            },
        };
        const opts = { trustAnchors: signer.root_anchors(rootKSK), now: () => now, zoneHandlers: true, cutDiscovery: mode };
        const verifiedSignatures = new VerifiedSignatures();
        const want = await result_text(new Verifier({ ...opts, resolver }), [qname, T('A')]);
        expect(want).toContain('"verdict":"bogus"');
        for (const _ of [1, 2]) {
            const honest = await new Verifier({ ...opts, resolver: auth, verifiedSignatures }).validate('www.a.test.', T('A'));
            expect(honest.verdict).toBe(Verdict.Secure);
            expect(await result_text(new Verifier({ ...opts, resolver, verifiedSignatures }), [qname, T('A')])).toBe(want);
        }
    });
});

describe('VerifierOptions.verifiedSignatures', () => {
    const h = build_go_hierarchy();

    it('is not set when nullish', async () => {
        for (const verifiedSignatures of [undefined, null as unknown as undefined]) {
            const v = limit_verifier(h, [], 'label', { verifiedSignatures });
            for (const _ of [1, 2]) expect((await v.validate(WWW, T('A'))).verdict).toBe(Verdict.Secure);
        }
        expect(computed).toHaveBeenCalledTimes(4 * 6);
    });

    it('must be a VerifiedSignatures', () => {
        const other = { size: 0, verify_with: () => () => true } as unknown as VerifiedSignatures;
        expect(() => limit_verifier(h, [], 'label', { verifiedSignatures: other })).toThrow(VerifierConfigError);
    });
});
