// Each answer is judged by itself, with the verified keys of its zone: the
// records of the DS answers on the way down are not joined with those of the
// answer to the query.
// Ports dnsdata-go `resolver/memory/separate_answers_test.go`.

import { DNSSecZone } from '../../../src/dnssec/dnssec_zone';
import { register_dnssec_handlers_into } from '../../../src/dnssec/handlers';
import * as signer from '../../../src/dnssec/signer';
import { ResolverResponse } from '../../../src/resolver/response';
import { prove_no_data, prove_nx_domain } from '../../../src/verifier/leaf_negative';
import { ReasonCode } from '../../../src/verifier/reason';
import { Resolver } from '../../../src/verifier/resolver';
import { Result } from '../../../src/verifier/result';
import { Verdict } from '../../../src/verifier/verdict';
import { Verifier } from '../../../src/verifier/verifier';
import { WireBuilder } from '../../../src/wire/dns_wire_util';
import { ResourceRecord, ResourceRecordHandler } from '../../../src/zone/dns_zone';
import { Registry } from '../../../src/zone/registry';
import { DENIAL_KINDS, MODES, T, outcome } from './denial_helpers';
import { Hierarchy, expiration, fixedKey, inception, newAuthority, now } from './helpers';
import {
    MAX_SIG_CHECKS, build_go_hierarchy, expect_beyond_limit, limit_verifier, longest_name, prepending, replacing,
    unsigned_nsec3s, with_bad_sigs,
} from './limit_helpers';
import { Edit, Edits, of_type, record, relabel, signed_by } from './record_helpers';

const LEAF = 'example.test.';
const WWW = 'www.example.test.';
const OCTETS_64K = 65536;

const leaf_ksk = (): signer.Key => fixedKey(LEAF, 'example-ksk', signer.FlagsKSK);

// signed_leaf returns a record of example.test. with an RRSIG over it by the
// zone.
function signed_leaf(owner: string, rrtype: string, value: string): ResourceRecord[] {
    const rr = record(owner, rrtype, value);
    return [rr, signed_by(leaf_ksk(), LEAF, [rr])];
}

// CountedA is an A record whose encodings are counted.
class CountedA extends ResourceRecordHandler {
    constructor(private readonly rr: ResourceRecord, private readonly on_encode: () => void) {
        super(rr);
    }

    get_wire_body(builder: WireBuilder): void {
        this.on_encode();
        const octets = Uint8Array.from(this.rr.value.split('.').map(Number));
        builder.append_uint16(octets.length);
        builder.append_bytes(octets);
    }

    clone(): CountedA {
        return new CountedA(this.rr, this.on_encode);
    }
}

// The cost of a signature check does not grow with the answers before it,
// and an RRset is put in canonical form once for all of its signatures.
it('does not encode the records of other answers, nor an RRset for each signature', async () => {
    const labels = 20;
    const records = 100; // in each answer
    const sigs = 200;
    const most = 5 * records; // encodings, a few of each record of the last answer
    const h = build_go_hierarchy();
    const auth = newAuthority(h, h.leaf);
    const qname = `${'a.'.repeat(labels)}${LEAF}`;
    const own = h.leaf.find_rrset(WWW, T('RRSIG')).map((sig) => relabel(sig, qname));
    let serial = 0;
    const resolver: Resolver = {
        async query(name: string, qtype: number): Promise<ResolverResponse> {
            const resp = await auth.query(name, qtype);
            if (!name.endsWith(`.${LEAF}`)) return resp;
            const rrset = Array.from({ length: records }, () => {
                serial++;
                return record(qname, 'A', `10.0.${Math.floor(serial / 256)}.${serial % 256}`);
            });
            const answer = qtype === T('A') ? with_bad_sigs('A', sigs)([...rrset, ...own], 0) : rrset;
            return { ...resp, rcode: 0, records: answer };
        },
    };
    let encoded = 0;
    const registry = new Registry();
    register_dnssec_handlers_into(registry);
    registry.register(T('A'), (rr) => new CountedA(rr, () => { encoded++; }));
    const v = new Verifier({ resolver, trustAnchors: signer.root_anchors(h.rootKSK), now: () => now, registry });
    expect((await v.validate(qname, T('A'))).verdict).toBe(Verdict.Bogus);
    expect(encoded).toBeGreaterThan(0);
    expect(encoded).toBeLessThanOrEqual(most);
});

// A check over an RRset of more than 64 KiB in the form that is signed counts
// once for each 64 KiB begun. The RRset itself still validates.
it('counts a check over a large RRset once for each 64 KiB', async () => {
    const records = 300;
    const octets = 16 + 2 + 2 + 4 + 2 + 2 + 255; // name, type, class, TTL, RDLENGTH, preference, exchange
    const units = Math.ceil(records * octets / OCTETS_64K);
    const own = 8 + units; // the rest of the walk, and the RRset's own signature
    const most = Math.floor((MAX_SIG_CHECKS - own) / units);
    const h = build_go_hierarchy();
    const label = 'x'.repeat(63);
    const target = `${label}.${label}.${label}.${label.slice(0, 61)}.`;
    const qname = 'm.example.test.';
    const rrset = Array.from({ length: records }, (_, i) => record(qname, 'MX', `${i} ${target}`));
    const answer = [...rrset, signed_by(leaf_ksk(), LEAF, rrset)];
    for (const added of [0, most, most + 1]) {
        const edit: Edit = () => with_bad_sigs('MX', added)(answer, 0);
        const res = await limit_verifier(h, [[qname, 'MX', edit]], 'label').validate(qname, T('MX'));
        if (added > most) expect_beyond_limit(res);
        else expect([added, res.verdict]).toEqual([added, Verdict.Secure]);
    }
});

// txt_of_size returns the value of a TXT record with octets octets of RDATA.
function txt_of_size(octets: number): string {
    const most = 256; // of one string, with its length
    return Array.from({ length: Math.ceil(octets / most) }, (_, i) =>
        `"${'x'.repeat(Math.min(octets - i * most, most) - 1)}"`).join(' ');
}

// An RRset of 64 KiB in the form that is signed counts once, and one of an
// octet more twice. The signatures that fill the limit are over another
// RRset.
it.each([[OCTETS_64K, 1], [OCTETS_64K + 1, 2]])('counts a check over an RRset of %d octets %d times', async (octets, counts) => {
    const qname = 'm.example.test.';
    const overhead = 16 + 2 + 2 + 4 + 2; // name, type, class, TTL, RDLENGTH
    const rest = 8; // the checks of the rest of the walk
    const most = MAX_SIG_CHECKS - rest - counts;
    const h = build_go_hierarchy();
    const answer = signed_leaf(qname, 'TXT', txt_of_size(octets - overhead));
    for (const added of [most, most + 1]) {
        const edits: Edits = [[qname, 'TXT', replacing(answer)], [LEAF, 'DS', with_bad_sigs('DS', added)]];
        const res = await limit_verifier(h, edits, 'label').validate(qname, T('TXT'));
        if (added > most) expect_beyond_limit(res);
        else expect([added, res.verdict]).toEqual([added, Verdict.Secure]);
    }
});

// ds_rrset_of_size returns the DS RRset of example.test. in the zone test.,
// with two DS records of an unassigned digest type more: octets octets in the
// form that is signed.
function ds_rrset_of_size(h: Hierarchy, octets: number): ResourceRecord[] {
    const overhead = 14 + 2 + 2 + 4 + 2; // name, type, class, TTL, RDLENGTH
    const own = overhead + 4 + 32; // the DS of the zone, with a SHA-256 digest
    const fixed = 4; // key tag, algorithm, digest type
    const digests = octets - own - 2 * (overhead + fixed);
    const sizes = [Math.floor(digests / 2), Math.ceil(digests / 2)];
    return [
        ...h.tld.find_rrset(LEAF, T('DS')),
        ...sizes.map((size, i) => record(LEAF, 'DS', `${i + 1} 13 250 ${'ab'.repeat(size)}`)),
    ];
}

// by_no_key is sig with a key tag that no key has.
function by_no_key(sig: ResourceRecord): ResourceRecord {
    const fields = sig.value.split(' ');
    return record(sig.label, 'RRSIG', [...fields.slice(0, 6), '1', ...fields.slice(7)].join(' '));
}

// What an RRset has beyond the first 64 KiB counts for each answer that
// carries it, also when no check is made of it: when its signatures were
// checked before, and when they name no key. An RRset of 64 KiB counts
// nothing more. The counts are those of every sibling implementation.
describe('a large RRset of which no check is made', () => {
    const h = build_go_hierarchy();
    const key = fixedKey('test.', 'test-ksk', signer.FlagsKSK);

    // The rest of the walk through the alias, which asks for the DS twice, is
    // 12 checks, and that of the walk up to the DS 5.
    it.each([
        [OCTETS_64K, 12 + 1, 5 + 1],
        [OCTETS_64K + 1, 12 + 2 + 1, 5 + 1],
        [2 * OCTETS_64K + 1, 12 + 3 + 2, 5 + 2],
    ])('counts one of %d octets', async (octets, again, no_key) => {
        const rrset = ds_rrset_of_size(h, octets);
        const sig = signed_by(key, 'test.', rrset);
        for (const [rrsig, own, want] of [[sig, again, Verdict.Secure], [by_no_key(sig), no_key, Verdict.Bogus]] as const) {
            const most = MAX_SIG_CHECKS - own;
            const with_added = (added: number): Promise<Result> => limit_verifier(h, [
                [LEAF, 'DS', replacing([...rrset, rrsig])], ['test.', 'DS', with_bad_sigs('DS', added)],
            ], 'label').validate('alias.example.test.', T('A'));
            const res = await with_added(most);
            expect([res.verdict, res.reasonCode === ReasonCode.SigCheckLimit]).toEqual([want, false]);
            expect_beyond_limit(await with_added(most + 1));
        }
    });

    // Of NSECs with one that does not encode, here with a name of more than
    // 255 octets, the ones before it count: they were encoded to find out.
    it.each([[1, 1, 1], [2, 2, 1], [3, 3, 2]])('counts one of %d times 64 KiB that does not encode', async (times, with_key, no_key) => {
        const size = 18 + 2 + 2 + 4 + 2 + 255 + 3; // name, type, class, TTL, RDLENGTH, next name, types
        const rest = 8; // the checks of the rest of the walk
        const label = 'x'.repeat(63);
        const next = `${label.slice(0, 59)}.${label}.${label}.${label.slice(0, 61)}.`;
        const rrset = Array.from({ length: Math.floor(times * OCTETS_64K / size) }, (_, i) =>
            record(WWW, 'NSEC', `${String(i).padStart(4, '0')}${next} A`));
        const sig = signed_by(leaf_ksk(), LEAF, rrset);
        const records = [...rrset, record(WWW, 'NSEC', `${'a.'.repeat(128)} A`)];
        for (const [rrsig, own] of [[sig, rest + with_key], [by_no_key(sig), rest + no_key]] as const) {
            const most = MAX_SIG_CHECKS - own;
            const with_added = (added: number): Promise<Result> => limit_verifier(h, [
                [WWW, 'MX', replacing([...records, rrsig])], [LEAF, 'DS', with_bad_sigs('DS', added)],
            ], 'label').validate(WWW, T('MX'));
            expect((await with_added(most)).verdict).toBe(Verdict.Indeterminate);
            expect_beyond_limit(await with_added(most + 1));
        }
    });
});

// The NSEC3s of one answer are not tested again at each step after it: one
// with a salt of its own in each answer costs a hash of the name asked for
// and of its ancestors, not of every name below as well.
it('does not test the NSEC3s of an answer at the steps after it', async () => {
    const labels = 60;
    const h = build_go_hierarchy({});
    const edits: Edits = unsigned_nsec3s(LEAF, labels).map((extra, i) =>
        [`${'a.'.repeat(i)}nope.example.test.`, 'DS', prepending([extra])] as const);
    const res = await limit_verifier(h, edits, 'label').validate(`${'a.'.repeat(labels)}nope.example.test.`, T('A'));
    expect(res.verdict).toBe(Verdict.SecureNXDomain);
});

// Rotating answers each query from the next of its authorities.
class Rotating implements Resolver {
    private asked = 0;

    constructor(private readonly authorities: readonly Resolver[]) {}

    async query(name: string, qtype: number, signal?: AbortSignal): Promise<ResolverResponse> {
        const next = this.authorities[this.asked % this.authorities.length];
        this.asked++;
        return next.query(name, qtype, signal);
    }
}

// A server that signs every answer when it is asked gives the same RRsets
// with other signatures each time. The longest name has the most answers.
describe.each(DENIAL_KINDS.slice(0, 2))('a server that signs each answer, $name', ({ nsec3 }) => {
    const count = 140; // more than one walk asks
    const h: Hierarchy = build_go_hierarchy(nsec3);
    const authorities = Array.from({ length: count }, (_, i) => newAuthority(h, signer.sign_zone(h.leafUnsigned, LEAF, h.leafKeys, {
        inception: new Date(inception.getTime() + i * 1000), expiration, nsec3,
    })));

    it.each(MODES)('stays within the limits, cuts by %s', async (cutDiscovery) => {
        const v = new Verifier({
            resolver: new Rotating(authorities), trustAnchors: signer.root_anchors(h.rootKSK), now: () => now,
            zoneHandlers: true, cutDiscovery,
        });
        const res = await v.validate(longest_name('nope'), T('A'));
        expect([res.verdict, res.reasonCode]).toEqual([Verdict.SecureNXDomain, undefined]);
    });
});

const with_values = (res: Result): string =>
    [outcome(res), ...(res.answer?.records ?? []).map((rr) => rr.value)].join(' ');

describe.each(MODES)('answers that change, cuts by %s', (mode) => {
    const h = build_go_hierarchy();

    // A server that makes the denial for each query lists other types in the
    // NSEC of one name, depending on the type asked for.
    it('takes an NSEC made for the query', async () => {
        const next = '\\000.www.example.test.';
        const edits: Edits = [
            [WWW, 'DS', replacing(signed_leaf(WWW, 'NSEC', `${next} A MX TXT RRSIG NSEC`))],
            [WWW, 'MX', replacing(signed_leaf(WWW, 'NSEC', `${next} A TXT RRSIG NSEC CAA`))],
        ];
        expect(outcome(await limit_verifier(h, edits, mode).validate(WWW, T('MX')))).toBe('secure-nodata');
    });

    // The signature covers the types that were read, so one that was not is
    // not taken to be absent.
    it('takes an NSEC without types, and none with a type that is not read', async () => {
        const next = '\\000.www.example.test.';
        const outcome_with = async (answer: ResourceRecord[]): Promise<string> =>
            outcome(await limit_verifier(h, [[WWW, 'MX', replacing(answer)]], mode).validate(WWW, T('MX')));
        expect(await outcome_with(signed_leaf(WWW, 'NSEC', next))).toBe('secure-nodata');
        const [, sig] = signed_leaf(WWW, 'NSEC', `${next} MX`);
        for (const types of ['', ' NOSUCHTYPE']) {
            expect(await outcome_with([record(WWW, 'NSEC', next + types), sig])).toBe('indeterminate');
        }
    });

    // A CNAME whose target is chosen for each answer. The one followed is
    // that of the answer to the query.
    it('follows the CNAME of the answer to the query', async () => {
        const qname = 'alias.example.test.';
        const edits: Edits = [
            [qname, 'DS', replacing(signed_leaf(qname, 'CNAME', WWW))],
            [qname, 'A', replacing(signed_leaf(qname, 'CNAME', 'ns1.example.test.'))],
        ];
        expect(with_values(await limit_verifier(h, edits, mode).validate(qname, T('A')))).toBe('secure 192.0.2.1');
    });

    // The SOA of a zone that was updated between two answers.
    it('takes the SOA of the answer to the query', async () => {
        const soa = signed_leaf(LEAF, 'SOA', 'ns1.example.test. hostmaster.example.test. 2 7200 3600 1209600 300');
        const edits: Edits = [[WWW, 'MX', (records) => [...soa, ...records.filter((rr) => rr.label !== LEAF)]]];
        const res = await limit_verifier(h, edits, mode).validate(WWW, T('MX'));
        expect([outcome(res), res.negativeSoa?.zone]).toEqual(['secure-nodata', LEAF]);
    });
});

// The exported proof functions are called with a zone that holds its keys
// itself, outside validate(). (dnsdata-go does not export them.)
it('uses the keys in the zone outside validate()', () => {
    const { leaf } = build_go_hierarchy();
    const zone_of = (records: readonly ResourceRecord[]): DNSSecZone => {
        const z = new DNSSecZone();
        for (const rr of records) z.add_rr(rr);
        return z;
    };
    const signed = zone_of(leaf.all_records());
    expect(prove_no_data(signed, LEAF, WWW, T('MX'))).not.toBeNull();
    expect(prove_nx_domain(signed, LEAF, 'nope.example.test.')).not.toBeNull();
    const no_keys = zone_of(leaf.all_records().filter((rr) => rr.type !== T('DNSKEY')));
    expect(prove_no_data(no_keys, LEAF, WWW, T('MX'))).toBeNull();
    expect(prove_nx_domain(no_keys, LEAF, 'nope.example.test.')).toBeNull();
});

// The outcome of a check is kept for the RRset it was made of. The alias is in
// the zone of its target, so its answers are asked for twice; the second time
// the RRSIGs that verified come with another RRset.
describe('an RRSIG that verified, with another RRset', () => {
    const added = fixedKey(LEAF, 'added-key', signer.FlagsKSK).dnskey_record(3600);
    const ds = record(LEAF, 'DS', `1 13 2 ${'ab'.repeat(32)}`);
    const in_class_ch: Edit = (records) => records.map((rr) => new ResourceRecord(rr.label, rr.ttl, 3, rr.type, rr.value));
    const without_last_key: Edit = (records) => {
        const [last] = of_type(records, 'DNSKEY').slice(-1);
        return records.filter((rr) => rr !== last);
    };
    const twice: Edit = (records) => [...records, ...records];

    it.each<[string, string, Edit, Verdict]>([
        ['a DNSKEY added', 'DNSKEY', (records) => [...records, added], Verdict.Bogus],
        ['a DNSKEY left out', 'DNSKEY', without_last_key, Verdict.Bogus],
        ['the DNSKEYs in another class', 'DNSKEY', in_class_ch, Verdict.Bogus],
        ['a DS added', 'DS', (records) => [...records, ds], Verdict.Bogus],
        ['the DS in another class', 'DS', in_class_ch, Verdict.Bogus],
        // The same RRsets.
        ['the DNSKEYs in another order', 'DNSKEY', (records) => [...records].reverse(), Verdict.Secure],
        ['the DNSKEYs twice', 'DNSKEY', twice, Verdict.Secure],
        ['the DS twice', 'DS', twice, Verdict.Secure],
    ])('%s', async (_what, rrtype, edit, want) => {
        let changed = false;
        const second: Edit = (records, asked) => {
            if (asked === 0) return records;
            changed = true;
            return edit(records, asked);
        };
        const res = await limit_verifier(build_go_hierarchy(), [[LEAF, rrtype, second]], 'label').validate('alias.example.test.', T('A'));
        expect([res.verdict, changed]).toEqual([want, true]);
    });
});

// The DNSKEYs at an apex are those the walk verified, with the signatures
// that came with them, also when the answer to the query has others.
it('answers with the DNSKEYs the walk verified', async () => {
    const h = build_go_hierarchy();
    const added = fixedKey(LEAF, 'added-key', signer.FlagsKSK).dnskey_record(3600);
    const later: Edit = (records, asked) => {
        if (asked === 0) return records;
        const rrset = [...of_type(records, 'DNSKEY'), added];
        return [...rrset, signed_by(leaf_ksk(), LEAF, rrset)];
    };
    const res = await limit_verifier(h, [[LEAF, 'DNSKEY', later]], 'label').validate(LEAF, T('DNSKEY'));
    expect([res.verdict, res.answer?.records.length]).toEqual([Verdict.Secure, h.leafKeys.length]);
});
