// Every field of an Answer that says something about the data must be what
// the signatures covered, whatever text a resolver hands the record over
// in: the value, the TTL, the class, the owner name and how many records
// there are.
// Ports dnsdata-go `resolver/memory/answer_signed_test.go`.

import * as signer from '../../../src/dnssec/signer';
import { new_authority, with_zone } from '../../../src/resolver/memory';
import { ResolverResponse } from '../../../src/resolver/response';
import { RRTypeName } from '../../../src/types/dns_type_table';
import { Resolver } from '../../../src/verifier/resolver';
import { Result } from '../../../src/verifier/result';
import { Verifier } from '../../../src/verifier/verifier';
import { format_generic_rdata } from '../../../src/wire/rdata_decoder';
import { ResourceRecord, new_resource_record_with_rdata } from '../../../src/zone/dns_zone';
import { MODES, REJECTED, SignedTest, T, outcome, validate } from './denial_helpers';
import { expiration, fixedKey, inception, now, readZone } from './helpers';
import { Edit, Edited, TTL, of_type, record, relabel } from './record_helpers';

const ZONE_TEXT = `$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 4294967295
@ NS ns.test.
ns A 192.0.2.1
a A 192.0.2.10
a A 192.0.2.11
aaaa AAAA 2001:db8::1
mapped AAAA ::ffff:192.0.2.1
mx MX 65535 mail.test.
srv SRV 1 65535 443 www.test.
txt TXT "one word" "two"
spf TXT v=spf1
caa CAA 255 issue "ca.test"
ptr PTR www.test.
tlsa TLSA 3 1 1 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
sshfp SSHFP 4 2 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
hinfo HINFO "cpu" "os"
naptr NAPTR 100 65535 "u" "E2U+sip" "!^.*$!sip:a@test!" .
uri URI 10 65535 "https://www.test/"
rp RP admin.test. txt.test.
loc LOC 35 0 0.000 N 139 0 0.000 E 10m 1m 10m 10m
svcb SVCB 1 www.test. alpn=h2 port=65535
https HTTPS 1 . alpn=h2
cert CERT 1 65535 8 AAEC
openpgpkey OPENPGPKEY AAEC
al CNAME a.test.
dn DNAME test.
`;

function build(): SignedTest {
    const opts = { inception, expiration };
    const rootKSK = fixedKey('.', 'root-ksk', signer.FlagsKSK);
    const tldKSK = fixedKey('test.', 'test-ksk', signer.FlagsKSK);
    const root = readZone(`. 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
test. 86400 NS ns.test.
test. 86400 DS ${tldKSK.ds(signer.DigestSHA256)}
`);
    const tld = signer.sign_zone(readZone(ZONE_TEXT), 'test.', [tldKSK], opts);
    const auth = new_authority(
        with_zone('.', signer.sign_zone(root, '.', [rootKSK], opts)),
        with_zone('test.', tld),
    );
    return { auth, tld, rootKSK };
}

// TAILS are texts to put after a value.
const TAILS = [
    ' 203.0.113.66', ' 10 evil.test.', '\tx', '\nx', ' ; x', '\u00a0x', ' "x"', ' evil=1', ' 00', '\\032x', '\x00x', 'x',
];
// LARGEST are the largest numbers a field of 8, 16 and 32 bits holds, with
// numbers it does not hold: two that are far too large, and the one that
// has the same low bits.
const LARGEST: ReadonlyArray<readonly [string, readonly string[]]> = [
    ['255', ['99999999999', '18446744073709551616', '511']],
    ['65535', ['99999999999', '18446744073709551616', '131071']],
    ['4294967295', ['99999999999', '18446744073709551616', '8589934591']],
];

// rewordings are other texts for value: with extra text after it, and with
// numbers that a field cannot hold. A record sent with extra text after its
// value can still encode to the RDATA that was signed; one with such a number
// does not encode.
function rewordings(value: string): string[] {
    return [
        ...TAILS.map((tail) => value + tail),
        ...LARGEST.filter(([most]) => value.includes(most))
            .flatMap(([most, others]) => others.map((other) => value.replace(most, other))),
        ' ' + value, '0' + value, '+' + value, 'x ' + value,
    ];
}

const REWORDINGS = rewordings('255 65535 4294967295').length;

// answer_text is the outcome with every record of the answer.
function answer_text(res: Result): string {
    const records = (res.answer?.records ?? []).map((rr) =>
        [rr.name, rr.ttl, rr.class, rr.type, rr.value, rr.rdata].join(' '));
    return [outcome(res), ...records.sort()].join('\n');
}

// signed_questions are the RRsets of the zone.
function signed_questions(w: SignedTest): Array<[string, string]> {
    const seen = new Map<string, [string, string]>();
    for (const rr of w.tld.all_records()) {
        if (rr.type !== T('RRSIG')) seen.set(`${rr.label}/${rr.type}`, [rr.label, RRTypeName(rr.type)]);
    }
    return [...seen.values()];
}

const w = build();

describe.each(MODES)('an answer holds what was signed, cutDiscovery %s', (mode) => {
    // A record whose text says more than the RDATA its signature covers is
    // answered as that RDATA, or not at all; sent next to the record itself
    // it is not a further record.
    it.each(signed_questions(w))('%s %s in other words', async (qname, qtype) => {
        const reworded = (rr: ResourceRecord, i: number): ResourceRecord => {
            const words = rewordings(rr.value);
            return record(rr.label, RRTypeName(rr.type), words[i % words.length]);
        };
        const want = answer_text(await validate(w, w.auth, mode, qname, qtype));
        const failures: string[] = [];
        for (let i = 0; i < REWORDINGS; i++) {
            const edits: ReadonlyArray<readonly [string, Edit]> = [
                ['instead', (records) => records.map((rr) => (rr.type === T('RRSIG') ? rr : reworded(rr, i)))],
                ['next to it', (records) => [...records, ...of_type(records, qtype).map((rr) => reworded(rr, i))]],
            ];
            for (const [what, edit] of edits) {
                let got: string;
                try {
                    got = answer_text(await validate(w, new Edited(w.auth, [[qname, qtype, edit]]), mode, qname, qtype));
                } catch {
                    continue; // a value that does not parse
                }
                if (got !== want && !REJECTED.test(got)) failures.push(`rewording ${i} ${what}: ${got}, want ${want}`);
            }
        }
        expect(failures).toEqual([]);
    });
});

// The value of an answer is the text a record read off the wire has, in the
// letter case received.
it.each([
    ['mx.test.', 'MX', '65535 Mail.Test.', '65535 Mail.Test.'],
    ['mx.test.', 'MX', '65535   mail.test.  x', '65535 mail.test.'],
    ['txt.test.', 'TXT', '"one word" two', '"one word" "two"'],
    ['spf.test.', 'TXT', 'v=spf1', '"v=spf1"'],
    ['sshfp.test.', 'SSHFP', '4 2 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff',
        '\\# 34 040200112233445566778899aabbccddeeff00112233445566778899aabbccddeeff'],
])('answers %s %s received as %s with %s', async (qname, qtype, received, want) => {
    const edit: Edit = (records) => [...of_type(records, 'RRSIG'), record(qname, qtype, received)];
    const res = await validate(w, new Edited(w.auth, [[qname, qtype, edit]]), 'label', qname, qtype);
    expect([outcome(res), res.answer?.records.map((rr) => rr.value)]).toEqual(['secure', [want]]);
});

// A signature covers the names in the RDATA of an RP in lowercase (RFC 4034
// §6.2), also when the record is held as the octets received, and those are
// what the answer has, once.
it.each(['instead', 'next to it'])('answers an RP with other letter case in its octets, sent %s', async (how) => {
    const signed = (await validate(w, w.auth, 'label', 'rp.test.', 'RP')).answer?.records.map((rr) => rr.rdata);
    expect(signed).toHaveLength(1);
    const octets = Buffer.from(signed![0], 'base64').map((c) => (c >= 0x61 && c <= 0x7a ? c - 0x20 : c));
    const text = format_generic_rdata(octets);
    for (const rr of [
        record('rp.test.', 'RP', text),
        new_resource_record_with_rdata('rp.test.', TTL, 'IN', 'RP', text, octets),
    ]) {
        const edit: Edit = (records) => [...(how === 'instead' ? of_type(records, 'RRSIG') : records), rr];
        const res = await validate(w, new Edited(w.auth, [['rp.test.', 'RP', edit]]), 'label', 'rp.test.', 'RP');
        expect([outcome(res), res.answer?.records.map((r) => r.rdata)]).toEqual(['secure', signed]);
    }
});

// renamed validates a.test. A with the owner names and the signer spelled
// as given.
function renamed(owner: string, by: string): Promise<Result> {
    const edit: Edit = (records) => records.map((rr) => (rr.type === T('RRSIG')
        ? record(owner, 'RRSIG', rr.value.replace(' test. ', () => ` ${by} `))
        : relabel(rr, owner)));
    return validate(w, new Edited(w.auth, [['a.test.', 'A', edit]]), 'label', 'a.test.', 'A');
}

// The owner of an answered record and the signer are the names as received
// if only the case of letters differs, and otherwise as a name read off the
// wire is written.
it.each([
    ['A.Test.', 'Test.', 'A.Test.', 'Test.'],
    ['\\097.test.', 'te\\115t.', 'a.test.', 'test.'],
    ['.a.test.', '.test.', 'a.test.', 'test.'],
])('names %s and %s are answered as %s and %s', async (owner, by, want_owner, want_signer) => {
    const res = await renamed(owner, by);
    expect([outcome(res), res.answer?.records[0].name, res.answer?.signatures[0].signer])
        .toEqual(['secure', want_owner, want_signer]);
});

// A name with an empty label in it has no wire form, so it is no spelling
// of the name asked for.
it.each([['a..test.', 'test.'], ['a.test.', 'test..']])('names %s and %s are not used', async (owner, by) => {
    expect(outcome(await renamed(owner, by))).toMatch(REJECTED);
});

// The TTL is not above the time the signature has left.
it('answers with a TTL that ends when the signature expires', async () => {
    const left = 90;
    const res = await validate(w, w.auth, 'label', 'a.test.', 'A', new Date(expiration.getTime() - left * 1000));
    expect([outcome(res), res.answer?.records[0].ttl]).toEqual(['secure', left]);
});

// WithTTL answers as the authority does, with ttl on every record.
class WithTTL implements Resolver {
    constructor(private readonly ttl: number) {}

    async query(name: string, qtype: number, signal?: AbortSignal): Promise<ResolverResponse> {
        const resp = await w.auth.query(name, qtype, signal);
        const records = resp.records.map((rr) =>
            new ResourceRecord(rr.label, this.ttl, rr.rrclass, rr.type, rr.value));
        return { ...resp, records };
    }
}

// The TTL of an answer, of an alias and of the SOA of a denial is at most
// the one that was signed (RFC 4035 §5.3.3). A shorter one is kept as
// received.
it.each([[2 ** 30, TTL], [60, 60]])('answers a TTL of %i with %i', async (received, want) => {
    const resolver = new WithTTL(received);
    const alias = await validate(w, resolver, 'label', 'al.test.', 'A');
    expect([alias.aliases?.map((a) => a.ttl), alias.answer?.records[0].ttl]).toEqual([[want], want]);
    const dname = await validate(w, resolver, 'label', 'a.dn.test.', 'A');
    expect(dname.aliases?.map((a) => [a.type, a.ttl])).toEqual([['dname', want]]);
    const denial = await validate(w, resolver, 'label', 'a.test.', 'MX');
    expect([denial.negativeSoa?.ttl, denial.negativeSoa?.negativeTtl]).toEqual([want, want]);
});

describe.each(MODES)('the records and signatures of an answer, cutDiscovery %s', (mode) => {
    // An RRset has one class, which its signatures cover, so one of its
    // records sent in another class is not answered.
    it.each([0, 1])('record %i in another class', async (changed) => {
        const edit: Edit = (records) => [
            ...of_type(records, 'A').map((rr, i) => (i === changed ? record(rr.label, 'A', rr.value, 'CHAOS') : rr)),
            ...of_type(records, 'RRSIG'),
        ];
        const res = await validate(w, new Edited(w.auth, [['a.test.', 'A', edit]]), mode, 'a.test.', 'A');
        expect(outcome(res)).toMatch(REJECTED);
    });

    // A signature that does not verify, or does not parse, is not listed
    // with the one that does, and its TTL does not count.
    it.each([
        ['does not verify', '7200'], ['does not parse', String(2 ** 32 + TTL)],
    ])('an RRSIG that %s', async (_what, ttl) => {
        const edit: Edit = (records) => {
            const sig = of_type(records, 'RRSIG')[0];
            return [record(sig.label, 'RRSIG', sig.value.replace(` ${TTL} `, ` ${ttl} `)), ...records];
        };
        const want = await validate(w, w.auth, mode, 'a.test.', 'A');
        const res = await validate(w, new Edited(w.auth, [['a.test.', 'A', edit]]), mode, 'a.test.', 'A');
        expect([outcome(res), res.answer]).toEqual(['secure', want.answer]);
        expect(res.answer?.signatures).toHaveLength(1);
    });
});

const CYCLE = 2 ** 32; // seconds after which the 32 bits of a date repeat
const YEAR_MS = 365 * 24 * 3600 * 1000;
const seconds = (at: Date): number => at.getTime() / 1000;
const as_number = (at: number): string => String(at);
const as_date = (at: number): string => new Date(at * 1000).toISOString().replace(/[-:T]/g, '').slice(0, 14);

// WithWindow answers as the authority does, with window in place of the
// expiration and inception fields of every RRSIG.
class WithWindow implements Resolver {
    constructor(private readonly window: string) {}

    async query(name: string, qtype: number, signal?: AbortSignal): Promise<ResolverResponse> {
        const resp = await w.auth.query(name, qtype, signal);
        const signed = ` ${seconds(expiration)} ${seconds(inception)} `;
        const records = resp.records.map((rr) => (rr.type === T('RRSIG')
            ? record(rr.label, 'RRSIG', rr.value.replace(signed, ` ${this.window} `)) : rr));
        return { ...resp, records };
    }
}

// The validity window that is checked is the one that was signed. A date
// 2^32 seconds away encodes to the same octets, but it is no value of the
// field.
describe.each(MODES)('a validity window 2^32 seconds away, cutDiscovery %s', (mode) => {
    it.each([
        ['expired, as a date', new Date(expiration.getTime() + YEAR_MS), 0, CYCLE, as_date],
        ['expired, as a number', new Date(expiration.getTime() + YEAR_MS), 0, CYCLE, as_number],
        ['not yet valid, as a date', new Date(inception.getTime() - YEAR_MS), -CYCLE, 0, as_date],
    ])('%s', async (_what, clock, from_shift, until_shift, write) => {
        const resolver = new WithWindow(
            `${write(seconds(expiration) + until_shift)} ${write(seconds(inception) + from_shift)}`);
        for (const [qname, qtype] of [['a.test.', 'A'], ['gone.test.', 'A'], ['a.test.', 'MX']]) {
            const got = outcome(await validate(w, resolver, mode, qname, qtype, clock));
            expect([qname, qtype, got]).toEqual([qname, qtype, expect.stringMatching(REJECTED)]);
        }
    });

    it('is not needed for the dates as they were signed', async () => {
        const resolver = new WithWindow(`${as_date(seconds(expiration))} ${as_date(seconds(inception))}`);
        expect(outcome(await validate(w, resolver, mode, 'a.test.', 'A'))).toBe('secure');
    });
});

// Only the letter case of a name is kept as received. A record that carries
// its RDATA and another text for it is answered as the RDATA.
it('answers with the RDATA next to another text for it', async () => {
    const rdata = Uint8Array.of(0, 1, 0, 0, 1, 0, 3, 2, 0x68, 0x32); // 1 . alpn=h2
    const edit: Edit = (records) => [...of_type(records, 'RRSIG'),
        new_resource_record_with_rdata('https.test.', TTL, 'IN', 'HTTPS', '1 . alpn=H2', rdata)];
    const res = await new Verifier({
        resolver: new Edited(w.auth, [['https.test.', 'HTTPS', edit]]),
        trustAnchors: signer.root_anchors(w.rootKSK), now: () => now,
    }).validate('https.test.', T('HTTPS'));
    expect([outcome(res), res.answer?.records.map((rr) => rr.value)])
        .toEqual(['secure', [expect.stringContaining('h2')]]);
});
