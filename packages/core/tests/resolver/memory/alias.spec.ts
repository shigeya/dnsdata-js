// Ports dnsdata-go `resolver/memory/alias_test.go`: alias answers as real
// authoritative servers send them — a wildcard CNAME synthesised for a
// query of any type (RFC 4592 §3.3.3), and a DNAME answer carrying the
// unsigned CNAME synthesised from it (RFC 6672 §5.3.1).

import * as signer from '../../../src/dnssec/signer';
import { StringToRRType } from '../../../src/types/dns_type_table';
import { Verdict } from '../../../src/verifier/verdict';
import { ResourceRecord, Zone } from '../../../src/zone/dns_zone';
import { Hierarchy, buildHierarchy, expiration, inception, newAuthority, newVerifier, now, readZone, sign } from './helpers';

const T = (name: string): number => StringToRRType(name);

// aliasLeafText is example.test. with a wildcard CNAME and a DNAME. It is
// kept apart from leafText so the shared vectors in testdata/signed stay
// unchanged.
const aliasLeafText = `$ORIGIN example.test.
$TTL 3600
@        SOA   ns1.example.test. hostmaster.example.test. 1 7200 3600 1209600 300
@        NS    ns1.example.test.
ns1      A     192.0.2.1
www      A     192.0.2.10
www      TXT   "hello"
*.wc     CNAME www.example.test.
old      DNAME new.example.test.
www.new  TXT   "moved"
`;

function aliasLeaf(h: Hierarchy): Zone {
    return sign(readZone(aliasLeafText), 'example.test.', h.leafKeys, inception, expiration);
}

function find(records: readonly ResourceRecord[], owner: string, type: number): ResourceRecord | undefined {
    return records.find((rr) => rr.label === owner && rr.type === type);
}

describe('memory authority: alias answers', () => {
    const h = buildHierarchy();
    const a = newAuthority(h, aliasLeaf(h));

    it('synthesises a wildcard CNAME for a query of another type', async () => {
        const resp = await a.query('x.sub.wc.example.test.', T('TXT'));
        expect(resp.rcode).toBe(0);
        expect(find(resp.records, 'x.sub.wc.example.test.', T('CNAME'))?.value).toBe('www.example.test.');
        expect(find(resp.records, '*.wc.example.test.', T('NSEC'))).toBeDefined();
    });

    it('adds the unsigned CNAME synthesised from a DNAME', async () => {
        const resp = await a.query('www.old.example.test.', T('TXT'));
        expect(resp.rcode).toBe(0);
        expect(find(resp.records, 'old.example.test.', T('DNAME'))).toBeDefined();
        const cname = find(resp.records, 'www.old.example.test.', T('CNAME'));
        expect(cname && `${cname.value} ${cname.ttl}`).toBe('www.new.example.test. 3600');
        expect(find(resp.records, 'www.old.example.test.', T('RRSIG'))).toBeUndefined();
    });

    // The last column is the alias hop's wildcard source ('' for none).
    it.each([
        ['wildcard CNAME for another type', 'x.sub.wc.example.test.', 'cname x.sub.wc.example.test. www.example.test.',
            '*.wc.example.test.'],
        ['DNAME with the synthesised CNAME', 'www.old.example.test.', 'dname old.example.test. www.new.example.test.', ''],
    ])('validates %s', async (_name, qname, hop, wildcard) => {
        const res = await newVerifier(h, a, now).validate(qname, T('TXT'));
        expect(`${res.verdict} ${res.bogusReason ?? ''}`.trim()).toBe(Verdict.Secure);
        expect(res.aliases?.map((s) => `${s.type} ${s.from} ${s.target}`)).toEqual([hop]);
        const mark = res.aliases?.[0]?.wildcard;
        expect(mark?.source ?? '').toBe(wildcard);
        if (mark) expect(mark.proofReason).not.toBe('');
        // The terminal answer is not synthesised.
        expect(res.wildcard).toBeUndefined();
    });
});

// withoutNSEC is z without its NSEC records and their signatures.
function withoutNSEC(z: Zone): Zone {
    const kept = z.print_canonical().split('\n').filter((line) => {
        const f = line.trim().split(/\s+/);
        return !(f.length >= 5 && (f[3] === 'NSEC' || (f[3] === 'RRSIG' && f[4] === 'NSEC')));
    });
    return readZone(kept.join('\n') + '\n');
}

// RFC 4035 §5.3.4 applies to an alias record as to a terminal answer: a
// CNAME synthesised from a wildcard without the proof that the next
// closer name does not exist could be a replayed wildcard, so the hop is
// Bogus and not followed.
describe('verifier: wildcard alias without its proof', () => {
    it('is Bogus with wildcard-proof-missing', async () => {
        const h = buildHierarchy();
        const v = newVerifier(h, newAuthority(h, withoutNSEC(aliasLeaf(h))), now);
        const res = await v.validate('x.sub.wc.example.test.', T('TXT'));
        expect(`${res.verdict} ${res.reasonCode ?? ''}`).toBe(`${Verdict.Bogus} wildcard-proof-missing`);
        expect(res.aliases ?? []).toEqual([]);
    });
});

// UF-011: each evidence list holds a record once, though the walk sees
// some records twice: again after an alias hop (each hop walks from the
// root), and in two answers that carry the same NSEC3 (the denials of DS
// at wild.example.test. and x.wild.example.test.).
describe('verifier: evidence holds each record once', () => {
    const h = buildHierarchy();
    const aliases = newVerifier(h, newAuthority(h, aliasLeaf(h)), now);
    const n3 = buildHierarchy({});
    const nsec3 = newVerifier(n3, newAuthority(n3, n3.leaf), now);

    it.each([
        ['after a wildcard CNAME hop', aliases, 'x.sub.wc.example.test.', 'TXT'],
        ['after a DNAME hop', aliases, 'www.old.example.test.', 'TXT'],
        ['one NSEC3 in two denials', nsec3, 'x.wild.example.test.', 'A'],
    ] as const)('%s', async (_name, v, qname, qtype) => {
        const { evidence } = await v.validate(qname, T(qtype));
        expect(evidence.dnskeys['example.test.']).toHaveLength(2);
        for (const lists of [evidence.dnskeys, evidence.dses, evidence.rrsigs]) {
            for (const [key, values] of Object.entries(lists)) {
                expect([key, new Set(values).size]).toEqual([key, values.length]);
            }
        }
    });
});

// UF-012: an RRSIG in the evidence is keyed by its owner and the type it
// covers, not by the type of the query whose answer carried it. Ports
// dnsdata-go TestHierarchy_EvidenceRRSIGKeyNamesTheCoveredType.
describe('verifier: the RRSIG evidence key names the covered type', () => {
    const h = buildHierarchy();
    const base = newVerifier(h, newAuthority(h, h.leaf), now);
    const n3 = buildHierarchy({});
    const nsec3 = newVerifier(n3, newAuthority(n3, n3.leaf), now);

    it.each([
        ['a CNAME answer', base, 'alias.example.test.', 'A', 'alias.example.test./CNAME'],
        ['NODATA proven by NSEC', base, 'www.example.test.', 'MX', 'www.example.test./NSEC'],
        ['no DS at a non-cut name', base, 'www.example.test.', 'A', 'www.example.test./NSEC'],
        ['NXDOMAIN proven by NSEC3', nsec3, 'nope.example.test.', 'A', ''],
    ] as const)('%s', async (_name, v, qname, qtype, want_key) => {
        const { rrsigs } = (await v.validate(qname, T(qtype))).evidence;
        if (want_key !== '') {
            expect([want_key, (rrsigs[want_key] ?? []).length > 0]).toEqual([want_key, true]);
        }
        for (const [key, values] of Object.entries(rrsigs)) {
            for (const value of values) {
                expect([value, key.split('/')[1]]).toEqual([value, value.split(' ')[0]]);
            }
        }
    });
});

// A name below a DNAME cannot be a zone cut (RFC 6672 §2.4), so the walker
// must not prove "no DS" for it from an opt-out NSEC3 that happens to
// cover its hash; that NSEC3 arrived as the denial for the DNAME owner
// itself. The DNAME hop is followed, and the target, which does not
// exist, is denied under opt-out: Insecure at the target, as for an
// explicit CNAME. The zone has few names, so that each NSEC3 covers a
// wide range, and many names are tried, because whether the NSEC3 covers
// a name's hash depends on the name.
describe('verifier: DNAME under an opt-out NSEC3 chain', () => {
    const sparseLeafText = `$ORIGIN example.test.
$TTL 3600
@        SOA   ns1.example.test. hostmaster.example.test. 1 7200 3600 1209600 300
@        NS    ns1.example.test.
ns1      A     192.0.2.1
old      DNAME new.example.test.
www.new  TXT   "moved"
`;
    const optOut = { optOut: true };
    const h = buildHierarchy(optOut);
    const leaf = signer.sign_zone(readZone(sparseLeafText), 'example.test.', h.leafKeys,
        { inception, expiration, nsec3: optOut });
    const v = newVerifier(h, newAuthority(h, leaf), now);

    it.each(Array.from({ length: 32 }, (_, i) => [`n${i}.old.example.test.`, `n${i}.new.example.test.`]))(
        '%s follows the DNAME to %s', async (qname, target) => {
            const res = await v.validate(qname, T('TXT'));
            expect(res.aliases?.map((s) => `${s.type} ${s.target}`)).toEqual([`dname ${target}`]);
            expect(`${res.verdict} ${res.insecureAt ?? ''}`).toBe(`${Verdict.Insecure} ${target}`);
        });
});
