// The number of NSEC3 hashes one validation computes.
// Ports dnsdata-go `resolver/memory/nsec3_hash_limit_test.go`.

import * as signer from '../../../src/dnssec/signer';
import { CutDiscovery } from '../../../src/verifier/cut';
import { MAX_ALIAS_HOPS, Verdict } from '../../../src/verifier/verdict';
import { ResourceRecord } from '../../../src/zone/dns_zone';
import { T } from './denial_helpers';
import { newAuthority, newVerifier, now } from './helpers';
import { appending, build_go_hierarchy, limit_verifier, prepending } from './limit_helpers';
import { record } from './record_helpers';

// The largest number of NSEC3 hashes one validation computes.
const MAX_HASHES = 3000;

// unsigned_nsec3s returns n NSEC3 records of zone without RRSIGs, each with
// a salt of its own, so that every name tested against them costs n hashes.
function unsigned_nsec3s(zone: string, n: number): ResourceRecord[] {
    const next = '0'.repeat(32);
    return Array.from({ length: n }, (_, i) =>
        record(`${String(i).padStart(32, '0')}.${zone}`, 'NSEC3', `1 0 0 ${i.toString(16).padStart(8, '0')} ${next} A`));
}

interface Case {
    name: string;
    mode: CutDiscovery;
    ask: [string, string];
    at: [string, string]; // the answer the records are added to
    zone: string;
    most: number;         // the most records that stay within the limit
    within: Verdict;
    beyond: Verdict;
}

const NOPE: Pick<Case, 'ask' | 'at' | 'zone' | 'most' | 'within' | 'beyond'> = {
    // nope, example.test. and *.example.test.
    ask: ['nope.example.test.', 'A'], at: ['nope.example.test.', 'A'], zone: 'example.test.', most: MAX_HASHES / 3 - 1,
    within: Verdict.SecureNXDomain, beyond: Verdict.Indeterminate,
};
const NO_DATA: typeof NOPE = {
    // www
    ask: ['www.example.test.', 'MX'], at: ['www.example.test.', 'MX'], zone: 'example.test.', most: MAX_HASHES - 1,
    within: Verdict.SecureNoData, beyond: Verdict.Indeterminate,
};
const WILDCARD: Omit<typeof NOPE, 'most'> = {
    ask: ['x.wild.example.test.', 'A'], at: ['x.wild.example.test.', 'A'], zone: 'example.test.',
    within: Verdict.Secure, beyond: Verdict.Bogus,
};

const CASES: Case[] = [
    { name: 'name does not exist', mode: 'label', ...NOPE },
    { name: 'name does not exist, by signer', mode: 'signer', ...NOPE },
    { name: 'type does not exist', mode: 'label', ...NO_DATA },
    { name: 'type does not exist, by signer', mode: 'signer', ...NO_DATA },
    // x.wild, and wild with the zone's own parameters only
    { name: 'wildcard expansion', mode: 'label', ...WILDCARD, most: MAX_HASHES - 2 },
    // x.wild, wild, example.test., test. and the root: the answer has no
    // NSEC3 that matches the closest encloser
    { name: 'wildcard expansion, by signer', mode: 'signer', ...WILDCARD, most: MAX_HASHES / 5 - 1 },
    {
        // insecure
        name: 'unsigned delegation', mode: 'label', ask: ['www.insecure.test.', 'A'], at: ['insecure.test.', 'DS'],
        zone: 'test.', most: MAX_HASHES - 1, within: Verdict.Insecure, beyond: Verdict.Indeterminate,
    },
    {
        // alias, example.test., test. and the root with those added only,
        // then www of the next hop with the zone's own parameters
        name: 'after an alias', mode: 'label', ask: ['alias.example.test.', 'MX'], at: ['alias.example.test.', 'DS'],
        zone: 'example.test.', most: Math.floor((MAX_HASHES - 1) / 4),
        within: Verdict.SecureNoData, beyond: Verdict.Indeterminate,
    },
    {
        name: 'positive answer', mode: 'label', ask: ['www.example.test.', 'A'], at: ['www.example.test.', 'DS'],
        zone: 'example.test.', most: MAX_HASHES - 1, within: Verdict.Secure, beyond: Verdict.Secure,
    },
];

// Up to the limit the records added change nothing. One more, and the
// NSEC3s prove nothing: what needs a denial is not Secure and not Insecure.
// The counts are those of every sibling implementation.
describe('NSEC3 hashes of one validation', () => {
    const h = build_go_hierarchy({});

    it.each(CASES)('$name', async (c) => {
        for (const [added, want] of [[c.most, c.within], [c.most + 1, c.beyond]] as const) {
            const v = limit_verifier(h, [[...c.at, prepending(unsigned_nsec3s(c.zone, added))]], c.mode);
            expect([added, (await v.validate(c.ask[0], T(c.ask[1]))).verdict]).toEqual([added, want]);
            // The next validation starts from zero.
            expect((await v.validate('ns1.example.test.', T('MX'))).verdict).toBe(Verdict.SecureNoData);
        }
    });

    // One without the flag may be among those not tested.
    it('an Opt-Out NSEC3 that verified does not make the answer Insecure beyond the limit', async () => {
        const opt_out = build_go_hierarchy({ optOut: true });
        const qname = 'x.wild.example.test.';
        for (const [added, want] of [[MAX_HASHES - 1, Verdict.Insecure], [MAX_HASHES, Verdict.Bogus]] as const) {
            const v = limit_verifier(opt_out, [
                ['wild.example.test.', 'DS', () => []],
                [qname, 'DS', () => []],
                [qname, 'A', appending(unsigned_nsec3s('example.test.', added))],
            ], 'label');
            expect([added, (await v.validate(qname, T('A'))).verdict]).toEqual([added, want]);
        }
    });

    // Aliases up to the limit of hops, each at a name of the most labels
    // and none sharing an ancestor below the apex, are the most a signed
    // zone can ask for: the hashes and the signature checks stay within
    // their limits.
    it.each<[string, signer.NSEC3Options | undefined]>([
        ['NSEC3', {}], ['NSEC', undefined],
    ])('the longest names and the most aliases stay within the limits, %s', async (_kind, nsec3) => {
        const labels = Math.floor((255 - '\x07example\x04test\x00'.length) / '\x01a'.length);
        const names = [...'bcdefghijkl'].map((branch) => `${'a.'.repeat(labels - 1)}${branch}.example.test.`);
        const aliases = names.slice(0, MAX_ALIAS_HOPS).map((n, i) => `${n} CNAME ${names[i + 1]}\n`);
        const deep = build_go_hierarchy(nsec3, aliases.join(''));
        const res = await newVerifier(deep, newAuthority(deep, deep.leaf), now).validate(names[0], T('A'));
        expect([res.verdict, res.aliases?.length]).toEqual([Verdict.SecureNXDomain, MAX_ALIAS_HOPS]);
    });
});
