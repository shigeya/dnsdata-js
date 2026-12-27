// The number of signature checks one validation makes.
// Ports dnsdata-go `resolver/memory/sig_check_limit_test.go`.

import { DNSKey } from '../../../src/dnssec/dnssec_rr';
import { CutDiscovery } from '../../../src/verifier/cut';
import { VerifierBogusError } from '../../../src/verifier/errors';
import { ReasonCode, result_error } from '../../../src/verifier/reason';
import { Result } from '../../../src/verifier/result';
import { Verdict } from '../../../src/verifier/verdict';
import { ResourceRecord } from '../../../src/zone/dns_zone';
import { T } from './denial_helpers';
import { Hierarchy } from './helpers';
import { build_go_hierarchy, limit_verifier } from './limit_helpers';
import { Edit, of_type } from './record_helpers';

// The largest number of signature checks of one validation.
const MAX_SIG_CHECKS = 2000;

// The octets of a P-256 signature, and where s starts.
const SIGNATURE_OCTETS = 64;
const S_OFFSET = 32;

// bad_signature is a signature that verifies nothing, the i-th of many.
function bad_signature(i: number): string {
    const signature = Buffer.alloc(SIGNATURE_OCTETS);
    signature[0] = 1;
    signature[S_OFFSET] = 1;
    signature.writeUInt32BE(i, 4);
    return signature.toString('base64');
}

// with_bad_sigs returns an edit that puts n RRSIGs before the answer's
// records: copies of its first one over type covered, each with a signature
// of its own that does not verify.
function with_bad_sigs(covered: string, n: number): Edit {
    return (records) => {
        const rr = of_type(records, 'RRSIG').find((sig) => sig.value.startsWith(`${covered} `));
        if (!rr) throw new Error(`no RRSIG over ${covered} to copy`);
        const fields = rr.value.split(' ').slice(0, -1).join(' ');
        const bad = Array.from({ length: n }, (_, i) =>
            new ResourceRecord(rr.label, rr.ttl, 'IN', 'RRSIG', `${fields} ${bad_signature(i)}`));
        return [...bad, ...records];
    };
}

// expect_beyond_limit checks that res reports the limit, and nothing but
// the failure.
function expect_beyond_limit(res: Result): void {
    expect([res.verdict, res.reasonCode]).toEqual([Verdict.Bogus, ReasonCode.SigCheckLimit]);
    expect(res.bogusReason).toBe(`more than ${MAX_SIG_CHECKS} signature checks`);
    expect(res.bogusAt).toBeTruthy();
    expect(result_error(res)).toBeInstanceOf(VerifierBogusError);
    const { answer, negativeSoa, negativeReason, wildcard, insecureAt, insecureReason } = res;
    expect({ answer, negativeSoa, negativeReason, wildcard, insecureAt, insecureReason }).toEqual({});
}

interface Case {
    name: string;
    mode: CutDiscovery;
    qname: string;
    at: [string, string]; // the answer the signatures are added to
    covered: string;
    own: number;          // the checks made without them
    within: Verdict;
}

const WWW = 'www.example.test.';
const NOPE = 'nope.example.test.';

// Of each zone: its DNSKEY against the DS or the trust anchor, the RRSIG
// over the DNSKEYs, and over the DS below the root.
const CASES: Case[] = [
    { name: 'answer', mode: 'label', qname: WWW, at: [WWW, 'A'], covered: 'A', own: 9, within: Verdict.Secure },
    { name: 'answer, by signer', mode: 'signer', qname: WWW, at: [WWW, 'A'], covered: 'A', own: 9, within: Verdict.Secure },
    { name: 'DS', mode: 'label', qname: WWW, at: ['example.test.', 'DS'], covered: 'DS', own: 9, within: Verdict.Secure },
    { name: 'DNSKEY', mode: 'label', qname: WWW, at: ['example.test.', 'DNSKEY'], covered: 'DNSKEY', own: 9, within: Verdict.Secure },
    { name: 'root DNSKEY', mode: 'label', qname: WWW, at: ['.', 'DNSKEY'], covered: 'DNSKEY', own: 9, within: Verdict.Secure },
    { name: 'denial', mode: 'label', qname: NOPE, at: [NOPE, 'A'], covered: 'NSEC', own: 11, within: Verdict.SecureNXDomain },
    { name: 'denial, by signer', mode: 'signer', qname: NOPE, at: [NOPE, 'A'], covered: 'NSEC', own: 11, within: Verdict.SecureNXDomain },
    { name: 'SOA of a denial', mode: 'label', qname: NOPE, at: [NOPE, 'A'], covered: 'SOA', own: 11, within: Verdict.SecureNXDomain },
    {
        name: 'wildcard expansion', mode: 'label', qname: 'x.wild.example.test.', at: ['x.wild.example.test.', 'A'],
        covered: 'A', own: 10, within: Verdict.Secure,
    },
    {
        name: 'unsigned delegation', mode: 'label', qname: 'www.insecure.test.', at: ['insecure.test.', 'DS'],
        covered: 'NSEC', own: 6, within: Verdict.Insecure,
    },
    { name: 'after an alias', mode: 'label', qname: 'alias.example.test.', at: [WWW, 'A'], covered: 'A', own: 18, within: Verdict.Secure },
];

// Up to the limit the signatures added change nothing. One more, and the
// verdict is Bogus, wherever they are, and also where the answers without
// them are Insecure. The counts are those of every sibling implementation.
describe('signature checks of one validation', () => {
    const h = build_go_hierarchy();

    it.each(CASES)('$name', async ({ mode, qname, at, covered, own, within }) => {
        const most = MAX_SIG_CHECKS - own;
        const checked = await limit_verifier(h, [[...at, with_bad_sigs(covered, most)]], mode).validate(qname, T('A'));
        expect([checked.verdict, checked.reasonCode === ReasonCode.SigCheckLimit]).toEqual([within, false]);

        const v = limit_verifier(h, [[...at, with_bad_sigs(covered, most + 1)]], mode);
        expect_beyond_limit(await v.validate(qname, T('A')));
        // The next validation starts from zero.
        if (at[0] === WWW) expect((await v.validate('ns1.example.test.', T('A'))).verdict).toBe(Verdict.Secure);
    });
});

// same_tag_keys returns the DNSKEY records of n keys with the key tag of
// key, whose octets they have in another order: the tag is a sum of 16-bit
// words.
function same_tag_keys(rr: ResourceRecord, n: number): string {
    const key = rr.get_handler() as DNSKey;
    const words = Array.from({ length: key.key_data.length / 2 }, (_, i) => [...key.key_data.subarray(2 * i, 2 * i + 2)]);
    const swaps = words.flatMap((_, i) => words.slice(i + 1).map((__, j) => [i, i + 1 + j] as const)).slice(0, n);
    return swaps.map(([i, j]) => {
        const swapped = words.map((w, at) => (at === i ? words[j] : at === j ? words[i] : w)).flat();
        return `${rr.label} 3600 DNSKEY ${key.flags} 3 ${key.algorithm} ${Buffer.from(swapped).toString('base64')}\n`;
    }).join('');
}

// Each key with the tag of a signature counts, so a zone that has many of
// them reaches the limit with few signatures.
it('counts every key with the tag of a signature', async () => {
    const same_tag = 99;
    const plain: Hierarchy = build_go_hierarchy();
    const h = build_go_hierarchy(undefined, same_tag_keys(plain.leafKeys[1].dnskey_record(3600), same_tag));
    // The rest of the walk is 8 checks, and each signature by the ZSK
    // same_tag + 1.
    const most = Math.floor((MAX_SIG_CHECKS - 8) / (same_tag + 1)) - 1;
    for (const added of [0, most]) {
        const res = await limit_verifier(h, [[WWW, 'A', with_bad_sigs('A', added)]], 'label').validate(WWW, T('A'));
        expect([added, res.verdict]).toEqual([added, Verdict.Secure]);
    }
    expect_beyond_limit(await limit_verifier(h, [[WWW, 'A', with_bad_sigs('A', most + 1)]], 'label').validate(WWW, T('A')));
});
