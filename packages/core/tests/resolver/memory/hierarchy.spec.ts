// Ports dnsdata-go `resolver/memory/memory_test.go` TestHierarchy_*:
// a fake root is the trust anchor (signer.root_anchors → the verifier's
// trustAnchors, the clock via its `now` option), and the in-memory
// authority answers every query the verifier makes.

import * as signer from '../../../src/dnssec/signer';
import { StringToRRType } from '../../../src/types/dns_type_table';
import { with_fault } from '../../../src/resolver/memory';
import { Verdict } from '../../../src/verifier/verdict';
import { VerifierNoDSError, VerifierResolverError } from '../../../src/verifier/errors';
import { ReasonCode, result_error } from '../../../src/verifier/reason';
import { Result } from '../../../src/verifier/result';
import { ResourceRecord, Zone } from '../../../src/zone/dns_zone';
import {
    VERDICT_CASES, buildHierarchy, expiration, inception, newAuthority, newVerifier, now, readZone, sign,
} from './helpers';

const T = (name: string): number => StringToRRType(name);
const RCODE_SERVFAIL = 2;
const MS_PER_DAY = 24 * 3600 * 1000;
// The largest NSEC3 iteration count the verifier uses.
const MAX_ITERATIONS = 50;

// Cases whose verdict is Insecure under NSEC3 opt-out: every NSEC3 has
// the flag, so a name whose next closer name is only covered may be an
// insecure delegation (RFC 5155 §6, §9.2). Names with a matching NSEC3
// stay Secure.
const OPT_OUT_INSECURE = [
    'name does not exist', 'name does not exist in the parent',
    'wildcard expansion', 'wildcard without the type',
    'wildcard CNAME followed', 'wildcard CNAME to a wildcard',
];

// verdictCases returns VERDICT_CASES, with the insecure ones turned
// into Insecure and a flag to check the opt-out reason.
function verdictCases(insecure: readonly string[] = []): [string, string, number, Verdict, boolean][] {
    return VERDICT_CASES.map(([name, qname, qtype, want]) => {
        const optOut = insecure.includes(name);
        return [name, qname, qtype, optOut ? Verdict.Insecure : want, optOut];
    });
}

// expect_insecure_code checks the reason code of an Insecure result: an
// Opt-Out span is opt-out, a proven absence of DS (NSEC, or a matching
// NSEC3) is no-ds, and both map to VerifierNoDSError (dnsdata-go UF-019).
function expect_insecure_code(res: Result): void {
    if (res.verdict !== Verdict.Insecure) return;
    const want = res.insecureReason?.includes('opt-out') ? ReasonCode.OptOut : ReasonCode.NoDS;
    expect(res.reasonCode).toBe(want);
    expect(result_error(res)).toBeInstanceOf(VerifierNoDSError);
}

describe.each([
    ['NSEC', undefined, []],
    ['NSEC3 RFC 9276', {}, []],
    ['NSEC3 salt+iterations', { iterations: 3, salt: new Uint8Array([0xab, 0xcd]) }, []],
    ['NSEC3 at the limit of iterations', { iterations: MAX_ITERATIONS }, []],
    ['NSEC3 opt-out', { optOut: true }, OPT_OUT_INSECURE],
] as [string, signer.NSEC3Options | undefined, string[]][])(
    'memory authority: private-root hierarchy verdicts, %s', (_chain, nsec3, insecure) => {
        const h = buildHierarchy(nsec3);
        const v = newVerifier(h, newAuthority(h, h.leaf), now);

        it.each(verdictCases(insecure))('%s', async (_name, qname, qtype, want, optOut) => {
            const res = await v.validate(qname, qtype);
            expect(`${res.verdict} ${res.bogusAt ?? ''} ${res.bogusReason ?? ''}`.trim()).toBe(want);
            if (optOut) expect(res.insecureReason).toContain('opt-out');
            expect_insecure_code(res);
        });
    });

// Above the limit an NSEC3 proves nothing: what needs a denial is not
// Secure and not Insecure, and an answer that needs none stays Secure.
// Ports dnsdata-go `resolver/memory/nsec3_iterations_test.go`.
describe.each([MAX_ITERATIONS + 1, 1000])('memory authority: %d NSEC3 iterations', (iterations) => {
    const h = buildHierarchy({ iterations });
    const v = newVerifier(h, newAuthority(h, h.leaf), now);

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

describe('memory authority: private-root hierarchy records', () => {
    const h = buildHierarchy();
    const v = newVerifier(h, newAuthority(h, h.leaf), now);

    it('records the wildcard expansion and the CNAME hop', async () => {
        const wild = await v.validate('x.wild.example.test.', T('A'));
        expect(wild.wildcard?.source).toBe('*.wild.example.test.');
        const alias = await v.validate('alias.example.test.', T('A'));
        expect(alias.aliases?.map((a) => [a.type, a.from, a.target, a.verdict])).toEqual([
            ['cname', 'alias.example.test.', 'www.example.test.', Verdict.Secure],
        ]);
    });
});

// C-7: Result.answer is the RRset that was validated — after a CNAME
// the target's RRset, for a wildcard the synthesised RRset at the query
// name, and for a type without a mnemonic its exact octets.
describe('memory authority: the validated answer', () => {
    const h = buildHierarchy();
    const v = newVerifier(h, newAuthority(h, h.leaf), now);
    const rfc3339 = (d: Date): string => d.toISOString().replace('.000Z', 'Z');

    it.each([
        ['alias.example.test.', 'www.example.test.', T('A'), '192.0.2.10', 3],
        ['x.wild.example.test.', 'x.wild.example.test.', T('A'), '192.0.2.20', 3],
        ['key.example.test.', 'key.example.test.', 65400,
            '\\# 35 030101000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 3],
    ] as const)('%s', async (qname, wantName, qtype, wantValue, wantLabels) => {
        const res = await v.validate(qname, qtype);
        const a = res.answer;
        expect(res.verdict).toBe(Verdict.Secure);
        expect(a?.records).toHaveLength(1);
        expect(a?.signatures.length).toBeGreaterThan(0);
        expect([a?.name, a?.records[0].value]).toEqual([wantName, wantValue]);
        expect(a?.signatures[0]).toMatchObject({
            labels: wantLabels,
            inception: rfc3339(inception),
            expiration: rfc3339(expiration),
        });
    });

    it('carries the exact TYPE65400 RDATA', async () => {
        const res = await v.validate('key.example.test.', 65400);
        const rdata = Buffer.from(res.answer?.records[0].rdata ?? '', 'base64');
        expect(rdata).toHaveLength(35);
        expect(rdata[0]).toBe(3);
    });
});

describe('memory authority: bogus hierarchies', () => {
    const h = buildHierarchy();

    it('a tampered RRset is Bogus', async () => {
        const tampered = new Zone();
        for (const rr of h.leaf.all_records()) {
            const value = rr.label === 'www.example.test.' && rr.type === T('A') ? '192.0.2.99' : rr.value;
            tampered.add_rr(new ResourceRecord(rr.label, rr.ttl, rr.rrclass, rr.type, value));
        }
        const v = newVerifier(h, newAuthority(h, tampered), now);
        expect((await v.validate('www.example.test.', T('A'))).verdict).toBe(Verdict.Bogus);
    });

    it('an expired signature is Bogus', async () => {
        const expired = sign(h.leafUnsigned, 'example.test.', h.leafKeys, inception,
            new Date(inception.getTime() + MS_PER_DAY));
        const v = newVerifier(h, newAuthority(h, expired), now);
        expect((await v.validate('www.example.test.', T('A'))).verdict).toBe(Verdict.Bogus);
    });
});

// C-1 acceptance: a zone with a TYPE65400 RRset is read, signed, printed,
// read back, and still validates.
describe('memory authority: print and read back', () => {
    it('TYPE65400 still validates after a canonical round trip', async () => {
        const h = buildHierarchy();
        const reread = readZone(h.leaf.print_canonical());
        const v = newVerifier(h, newAuthority(h, reread), now);
        const res = await v.validate('key.example.test.', 65400);
        expect(`${res.verdict} ${res.bogusReason ?? ''}`.trim()).toBe(Verdict.Secure);
    });
});

describe('memory authority: fault injection', () => {
    it('answers the faulted query with the RCODE and the verifier fails with a resolver error', async () => {
        const h = buildHierarchy();
        const a = newAuthority(h, h.leaf, with_fault('www.example.test.', T('A'), RCODE_SERVFAIL));
        const resp = await a.query('www.example.test.', T('A'));
        expect(resp).toEqual({ records: [], ad: false, rcode: RCODE_SERVFAIL });
        const v = newVerifier(h, a, now);
        await expect(v.validate('www.example.test.', T('A'))).rejects.toBeInstanceOf(VerifierResolverError);
    });
});
