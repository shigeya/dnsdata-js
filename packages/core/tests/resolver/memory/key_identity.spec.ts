// What the verifier uses must be what it verified: the keys of the DNSKEY
// RRset that chained to the DS, the records of the RRset whose signature
// was checked. These specs add records under other spellings of a name,
// and answers that change between two queries, and allow only the outcome
// of the authority's own answers or a rejected one.
// Ports dnsdata-go `resolver/memory/key_identity_test.go`.

import * as signer from '../../../src/dnssec/signer';
import { DNSKey } from '../../../src/dnssec/dnssec_rr';
import { DNSSecZone } from '../../../src/dnssec/dnssec_zone';
import { rrsig_labels } from '../../../src/dnssec/dnssec_util';
import { Authority, new_authority, with_zone } from '../../../src/resolver/memory';
import { ResolverResponse } from '../../../src/resolver/response';
import { RRClassName, RRTypeName } from '../../../src/types/dns_type_table';
import { CutDiscovery } from '../../../src/verifier/cut';
import { Resolver } from '../../../src/verifier/resolver';
import { Result } from '../../../src/verifier/result';
import { ResourceRecord } from '../../../src/zone/dns_zone';
import { DENIAL_KINDS, DenialKind, MODES, NSEC_KIND, REJECTED, SignedTest, T, outcome, validate } from './denial_helpers';
import { expiration, fixedKey, inception, readZone } from './helpers';

const ZONE = 'ks.test.';
const CHILD = 'a.ks.test.';
const OUTSIDER_SEED = 'identity-outsider';
const TTL = 3600;

// build_identity_zones is the hierarchy . → test. → ks.test. →
// a.ks.test., each zone signed by one key.
function build_identity_zones(kind: DenialKind): SignedTest {
    const opts = { inception, expiration, nsec3: kind.nsec3 };
    const key = (apex: string, seed: string): signer.Key => fixedKey(apex, seed, signer.FlagsKSK);
    const rootKSK = key('.', 'root-ksk');
    const tldKSK = key('test.', 'identity-test-ksk');
    const zoneKSK = key(ZONE, 'identity-zone-ksk');
    const childKSK = key(CHILD, 'identity-child-ksk');
    const signed = (apex: string, k: signer.Key, text: string) => signer.sign_zone(readZone(text), apex, [k], opts);
    const tld = signed('test.', tldKSK, `$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
ns A 192.0.2.53
ks NS ns.ks.test.
ks DS ${zoneKSK.ds(signer.DigestSHA256)}
ns.ks A 192.0.2.54
`);
    const auth = new_authority(
        with_zone('.', signed('.', rootKSK, `. 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
test. 86400 NS ns.test.
test. 86400 DS ${tldKSK.ds(signer.DigestSHA256)}
`)),
        with_zone('test.', tld),
        with_zone(ZONE, signed(ZONE, zoneKSK, `$ORIGIN ks.test.
$TTL 3600
@ SOA ns.ks.test. hostmaster.ks.test. 1 7200 3600 1209600 300
@ NS ns.ks.test.
ns A 192.0.2.54
real A 192.0.2.30
alias CNAME real.ks.test.
d DNAME a.ks.test.
a NS ns.a.ks.test.
a DS ${childKSK.ds(signer.DigestSHA256)}
ns.a A 192.0.2.55
`)),
        with_zone(CHILD, signed(CHILD, childKSK, `$ORIGIN a.ks.test.
$TTL 3600
@ SOA ns.a.ks.test. hostmaster.a.ks.test. 1 7200 3600 1209600 300
@ NS ns.a.ks.test.
ns A 192.0.2.55
www A 192.0.2.40
`)));
    return { auth, tld, rootKSK };
}

// spellings are other ways to write name, and names that only a Unicode
// case mapping, or keeping the low 8 bits of a character, takes for it.
function spellings(name: string): ReadonlyArray<readonly [string, string]> {
    return [
        ['same', name],
        ['upper case', name.toUpperCase()],
        ['one capital', name[0].toUpperCase() + name.slice(1)],
        ['no final dot', name.slice(0, -1)],
        ['decimal escape', name.replace('s', '\\115')],
        ['capital escape', name.replace('s', '\\083')],
        ['letter escape', name.replace('s', '\\s')],
        ['leading dot', '.' + name],
        ['Kelvin sign', name.replace('k', '\u212a')],
        ['long s', name.replace('s', '\u017f')],
        ['same low 8 bits', name.replace('k', '\u016b')],
        ['surrounding space', ' ' + name],
    ];
}

// can_sign_as reports whether an RRSIG value can name a signer so: without
// white space, and of octets only.
function can_sign_as(name: string): boolean {
    return [...name].every((c) => c > ' ' && c <= '\u00ff');
}

function record(owner: string, rrtype: string, value: string, rrclass = 'IN'): ResourceRecord {
    return new ResourceRecord(owner, TTL, rrclass, rrtype, value);
}

function relabel(rr: ResourceRecord, owner: string): ResourceRecord {
    return record(owner, RRTypeName(rr.type), rr.value, RRClassName(rr.rrclass));
}

// outsider is a key of no zone, and its DNSKEY record owned by owner.
function outsider(owner: string): { rr: ResourceRecord; key: signer.Key } {
    const key = fixedKey(ZONE, OUTSIDER_SEED, signer.FlagsKSK);
    return { key, rr: relabel(key.dnskey_record(TTL), owner) };
}

// signed_by is an RRSIG over rrset by key, naming signer_name.
function signed_by(key: signer.Key, signer_name: string, rrset: readonly ResourceRecord[]): ResourceRecord {
    const { label, type } = rrset[0];
    const zone = new DNSSecZone();
    for (const rr of rrset) zone.add_rr(relabel(rr, label));
    const signing: DNSKey = key.signing_key(signer_name);
    const sig = zone.sign_rr(label, TTL, type, signing,
        inception.getTime() / 1000, expiration.getTime() / 1000, rrsig_labels(label));
    if (sig === null) throw new Error(`nothing to sign at ${label}`);
    return sig;
}

type Edit = (records: ResourceRecord[], asked: number) => ResourceRecord[];
// [name, type, edit] rewrites the authority's answer to one question; edit
// also gets how many times the question was asked before.
type Edits = ReadonlyArray<readonly [string, string, Edit]>;

class Edited implements Resolver {
    private readonly asked = new Map<string, number>();

    constructor(private readonly auth: Authority, private readonly edits: Edits) {}

    async query(name: string, qtype: number, signal?: AbortSignal): Promise<ResolverResponse> {
        const resp = await this.auth.query(name, qtype, signal);
        const question = `${name}/${qtype}`;
        const asked = this.asked.get(question) ?? 0;
        this.asked.set(question, asked + 1);
        const found = this.edits.find(([n, t]) => n === name && T(t) === qtype);
        return found ? { ...resp, rcode: 0, records: found[2]([...resp.records], asked) } : resp;
    }
}

const adding = (...extra: ResourceRecord[]): Edit => (records) => [...records, ...extra];
const replacing = (...records: ResourceRecord[]): Edit => () => records;
const of_type = (records: readonly ResourceRecord[], rrtype: string): ResourceRecord[] =>
    records.filter((rr) => rr.type === T(rrtype));

function with_values(res: Result): string {
    return [outcome(res), ...(res.answer?.records ?? []).map((rr) => rr.value)].join(' ');
}

// run is the outcome of a question with the answers rewritten; a
// validation that throws gives no answer and counts as rejected.
async function run(w: SignedTest, mode: CutDiscovery, edits: Edits, qname: string, qtype: string): Promise<string> {
    try {
        return with_values(await validate(w, new Edited(w.auth, edits), mode, qname, qtype));
    } catch (e: unknown) {
        return `bogus (threw ${e instanceof Error ? e.message : String(e)})`;
    }
}

// not_honest is empty when the outcome is the authority's own or a
// rejected one, and describes it otherwise.
async function not_honest(w: SignedTest, mode: CutDiscovery, what: string, edits: Edits,
                          qname: string, qtype: string): Promise<string[]> {
    const want = with_values(await validate(w, w.auth, mode, qname, qtype));
    const got = await run(w, mode, edits, qname, qtype);
    return got === want || REJECTED.test(got) ? [] : [`${what}: ${qname} ${qtype} = ${got}, want ${want}`];
}

describe.each(MODES)('only verified keys and records are used, cutDiscovery %s', (mode) => {
    const w = build_identity_zones(NSEC_KIND);

    // A DNSKEY added to a zone's DNSKEY answer is not a key of the zone.
    it.each(spellings(ZONE))('a key added to the DNSKEY answer: %s', async (_what, owner) => {
        const { rr: keyRR, key } = outsider(owner);
        const forged: ReadonlyArray<readonly [string, string, string, ResourceRecord]> = [
            ['real.ks.test.', 'real.ks.test.', 'A', record('real.ks.test.', 'A', '203.0.113.66')],
            ['alias.ks.test.', 'alias.ks.test.', 'A', record('alias.ks.test.', 'CNAME', 'www.a.ks.test.')],
            ['real.d.ks.test.', 'real.d.ks.test.', 'A', record('d.ks.test.', 'DNAME', 'ks.test.')],
            ['real.ks.test.', 'real.ks.test.', 'A', record(ZONE, 'NSEC', 'zz.ks.test. NS SOA RRSIG NSEC DNSKEY')],
            ['www.a.ks.test.', CHILD, 'DS', record(CHILD, 'NSEC', 'zz.ks.test. NS RRSIG NSEC')],
        ];
        const failures: string[] = [];
        for (const signer_name of [owner, ZONE].filter(can_sign_as)) {
            for (const [qname, at, rrtype, rr] of forged) {
                failures.push(...await not_honest(w, mode, `${RRTypeName(rr.type)} signed as ${signer_name}`, [
                    [ZONE, 'DNSKEY', adding(keyRR)],
                    [at, rrtype, replacing(rr, signed_by(key, signer_name, [rr]))],
                ], qname, 'A'));
            }
        }
        expect(failures).toEqual([]);
    });

    // A DS for the added key, itself added to the parent's DS answer, does
    // not authenticate it, neither for data nor as the signer of the
    // zone's DNSKEY RRset.
    it.each(spellings(ZONE).filter(([, owner]) => can_sign_as(owner)))('a DS added too: %s', async (_what, owner) => {
        const { rr: variant, key } = outsider(owner);
        const { rr: plain } = outsider(ZONE);
        const a = record('real.ks.test.', 'A', '203.0.113.66');
        expect(await not_honest(w, mode, 'added DS', [
            [ZONE, 'DS', adding(record(owner, 'DS', key.ds(signer.DigestSHA256)))],
            [ZONE, 'DNSKEY', (records) =>
                [...records, plain, variant, signed_by(key, owner, [...of_type(records, 'DNSKEY'), plain])]],
            ['real.ks.test.', 'A', replacing(a, signed_by(key, ZONE, [a]))],
        ], 'real.ks.test.', 'A')).toEqual([]);
    });

    // The DNSKEY RRset of an apex is asked for once as the zone's keys and
    // once more as the answer.
    it.each(['.', 'test.', ZONE])('a key only the later DNSKEY answer holds: %s', async (name) => {
        const { rr, key } = outsider(name);
        const later: Edit = (records, asked) => {
            if (asked === 0) return records;
            const rrset = [...of_type(records, 'DNSKEY'), rr];
            return [...rrset, signed_by(key, name, rrset)];
        };
        expect(await not_honest(w, mode, 'later answer', [[name, 'DNSKEY', later]], name, 'DNSKEY')).toEqual([]);
    });

    // The name an alias leads to is the one in the RDATA its RRSIG covers.
    it.each([['alias.ks.test.', 'CNAME'], ['www.d.ks.test.', 'DNAME']])('other text in the value: %s %s', async (qname, rrtype) => {
        const failures: string[] = [];
        for (const tail of [' x.a.ks.test.', '\tx.a.ks.test.', '\u00a0x.a.ks.test.']) {
            const e: Edit = (records) => records.map((rr) =>
                (rr.type === T(rrtype) ? record(rr.label, rrtype, rr.value + tail) : rr));
            failures.push(...await not_honest(w, mode, `value + ${JSON.stringify(tail)}`, [[qname, 'A', e]], qname, 'A'));
        }
        expect(failures).toEqual([]);
    });

    // The class is part of what an RRSIG covers.
    it('a record of another class is not part of a verified answer', async () => {
        const e: Edit = (records) => [...records, record('real.ks.test.', 'A', '192.0.2.30', 'CHAOS')];
        const res = await validate(w, new Edited(w.auth, [['real.ks.test.', 'A', e]]), mode, 'real.ks.test.', 'A');
        expect((res.answer?.records ?? []).filter((rr) => rr.class !== 1)).toEqual([]);
    });
});

const ADDED: ReadonlyArray<readonly [string, string, string, string]> = [
    ['real.ks.test.', 'A', 'A', '203.0.113.66'],
    ['alias.ks.test.', 'A', 'CNAME', 'ns.ks.test.'],
    ['www.d.ks.test.', 'A', 'DNAME', 'ks.test.'],
    ['real.ks.test.', 'MX', 'NSEC', 'zz.ks.test. A RRSIG NSEC'],
    ['nope.ks.test.', 'A', 'NSEC', 'zz.ks.test. A RRSIG NSEC'],
];

const MIXED: ReadonlyArray<readonly [string, string]> = [
    ['real.ks.test.', 'A'], ['alias.ks.test.', 'A'], ['www.d.ks.test.', 'A'], ['www.a.ks.test.', 'A'],
    ['real.ks.test.', 'MX'], ['nope.ks.test.', 'A'], [ZONE, 'DNSKEY'], [ZONE, 'SOA'],
];

describe.each(MODES)('spellings of an owner name, cutDiscovery %s', (mode) => {
    describe.each(DENIAL_KINDS)('$name', (kind) => {
        const w = build_identity_zones(kind);

        // A record added to a signed RRset under another spelling, with the
        // RRset's own RRSIG copied there, is not used.
        it.each(ADDED)('%s %s with another %s', async (qname, qtype, rrtype, value) => {
            const resp = await w.auth.query(qname, T(qtype));
            const failures: string[] = [];
            for (const rr of of_type(resp.records, rrtype)) {
                for (const [what, owner] of spellings(rr.label)) {
                    const sigs = of_type(resp.records, 'RRSIG')
                        .filter((sig) => sig.label === rr.label && owner !== rr.label).map((sig) => relabel(sig, owner));
                    const e: Edit = (records) => [record(owner, rrtype, value), ...sigs, ...records];
                    failures.push(...await not_honest(w, mode, what, [[qname, qtype, e]], qname, qtype));
                }
            }
            expect(failures).toEqual([]);
        });

        // An answer that spells the owner names of one RRset in different
        // ways, as a server may, validates as the lower-case one does.
        it.each(MIXED)('%s %s in mixed case', async (qname, qtype) => {
            const mixed: Resolver = {
                query: async (name, t, signal) => {
                    const resp = await w.auth.query(name, t, signal);
                    return {
                        ...resp,
                        records: resp.records.map((rr, i) => (i % 2 === 0 ? relabel(rr, rr.label.toUpperCase()) : rr)),
                    };
                },
            };
            const want = with_values(await validate(w, w.auth, mode, qname, qtype));
            expect(with_values(await validate(w, mixed, mode, qname, qtype))).toBe(want);
        });
    });
});
