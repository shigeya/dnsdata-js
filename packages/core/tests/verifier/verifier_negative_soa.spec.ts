// Result.negativeSoa and AliasStep.ttl (UP-025).
// Ports dnsdata-go `verifier/negative_soa_test.go` and the TTL checks of
// `verifier/alias_test.go`.

import * as crypto from 'crypto';

import { DNSSecZone } from '../../src/dnssec/dnssec_zone';
import { DNSKey, RRSig } from '../../src/dnssec/dnssec_rr';
import { ResourceRecord } from '../../src/zone/dns_zone';
import { StringToRRType } from '../../src/types/dns_type_table';
import { RootAnchors } from '../../src/dnssec/root_anchors';
import { Verifier, Verdict, Resolver } from '../../src/verifier';
import { NegativeSOA, Result } from '../../src/verifier/result';
import { tampered } from './key_auth_fixtures';

const T = (name: string): number => StringToRRType(name);
const TYPE_RRSIG = T('RRSIG');

const INCEPTION = 1000000000;
const EXPIRE    = 2000000000;
const NOW       = new Date(1500000000 * 1000);
const SOA_RDATA_PREFIX = 'ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 ';

//////////////////////////////////////////////////////////// fixtures

interface ZoneSetup {
    apex: string;
    zone: DNSSecZone;
    ksk: DNSKey;
}

function make_zone(apex: string): ZoneSetup {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const jwk = publicKey.export({ format: 'jwk' }) as { n: string; e: string };
    const n = Buffer.from(jwk.n, 'base64url');
    const e = Buffer.from(jwk.e, 'base64url');
    const keyB64 = Buffer.concat([Buffer.from([e.length]), e, n]).toString('base64');

    const zone = new DNSSecZone();
    zone.add_rr_from_parts(apex, 3600, 'IN', 'DNSKEY', `257 3 8 ${keyB64}`);
    const ksk = zone.find_rr(apex, T('DNSKEY'))!.get_handler() as DNSKey;
    ksk.set_private_key(privateKey);
    const setup = { apex, zone, ksk };
    add_signed_ttl(setup, apex, 'DNSKEY', 3600, null);
    return setup;
}

// add_signed_ttl adds (owner, type, value) with the given TTL and signs
// the RRset; value null signs what is already there.
function add_signed_ttl(setup: ZoneSetup, owner: string, type: string, ttl: number, value: string | null): void {
    if (value !== null) setup.zone.add_rr_from_parts(owner, ttl, 'IN', type, value);
    const rrsig = setup.zone.sign_rr(owner, ttl, T(type), setup.ksk, INCEPTION, EXPIRE);
    if (rrsig) setup.zone.add_rr(rrsig);
}

function add_signed(setup: ZoneSetup, owner: string, type: string, value: string): void {
    add_signed_ttl(setup, owner, type, 300, value);
}

function ds_digest(ksk: DNSKey): string {
    return crypto.createHash('sha256').update(Buffer.from(ksk.get_ds_digest_data())).digest('hex');
}

function delegate(parent: ZoneSetup, child: ZoneSetup): void {
    add_signed_ttl(parent, child.apex, 'DS', 3600,
        `${child.ksk.key_tag} ${child.ksk.algorithm} 2 ${ds_digest(child.ksk)}`);
}

function trust_anchor_for(setup: ZoneSetup): RootAnchors {
    return {
        lastUpdated: '2026-01-01',
        source: 'test',
        ds: [{ keyTag: setup.ksk.key_tag, algorithm: setup.ksk.algorithm, digestType: 2, digest: ds_digest(setup.ksk) }],
        dnskeys: [],
    };
}

function with_sigs(z: DNSSecZone, name: string, type: number): ResourceRecord[] {
    const out = [...z.find_rrset(name, type)];
    for (const rr of z.find_rrset(name, TYPE_RRSIG)) {
        const h = rr.get_handler();
        if (h instanceof RRSig && h.type_covered === type) out.push(rr);
    }
    return out;
}

class MapResolver implements Resolver {
    private readonly map = new Map<string, ResourceRecord[]>();

    set(name: string, qtype: number, records: ResourceRecord[]): void {
        this.map.set(`${name} ${qtype}`, records);
    }

    async query(name: string, qtype: number): Promise<{ records: ResourceRecord[]; ad: boolean; rcode: number }> {
        return { records: this.map.get(`${name} ${qtype}`) ?? [], ad: false, rcode: 0 };
    }
}

type SoaShape = 'absent' | 'signed' | 'tampered';

// Chain is a signed root → com. → example.com. tree in which
// www.example.com. owns only an A record (so AAAA is NODATA) and
// alias.example.com. is a CNAME to it.
class Chain {
    readonly root = make_zone('.');
    readonly com = make_zone('com.');
    readonly leaf = make_zone('example.com.');
    readonly resolver = new MapResolver();

    constructor(soaTtl: number, soaValue: string, shape: SoaShape) {
        delegate(this.root, this.com);
        delegate(this.com, this.leaf);
        add_signed(this.leaf, 'www.example.com.', 'A', '192.0.2.1');
        add_signed(this.leaf, 'www.example.com.', 'NSEC', 'z.example.com. A RRSIG NSEC');
        add_signed(this.leaf, 'alias.example.com.', 'CNAME', 'www.example.com.');

        let negative = with_sigs(this.leaf.zone, 'www.example.com.', T('NSEC'));
        if (shape !== 'absent') {
            add_signed_ttl(this.leaf, 'example.com.', 'SOA', soaTtl, soaValue);
            const [soa, ...sigs] = with_sigs(this.leaf.zone, 'example.com.', T('SOA'));
            negative = [soa, ...(shape === 'tampered' ? sigs.map(tampered) : sigs), ...negative];
        }

        const r = this.resolver;
        r.set('.', T('DNSKEY'), with_sigs(this.root.zone, '.', T('DNSKEY')));
        r.set('com.', T('DS'), with_sigs(this.root.zone, 'com.', T('DS')));
        r.set('com.', T('DNSKEY'), with_sigs(this.com.zone, 'com.', T('DNSKEY')));
        r.set('example.com.', T('DS'), with_sigs(this.com.zone, 'example.com.', T('DS')));
        r.set('example.com.', T('DNSKEY'), with_sigs(this.leaf.zone, 'example.com.', T('DNSKEY')));
        r.set('www.example.com.', T('AAAA'), negative);
        r.set('alias.example.com.', T('AAAA'), with_sigs(this.leaf.zone, 'alias.example.com.', T('CNAME')));
    }

    validate(qname: string, qtype: number): Promise<Result> {
        const v = new Verifier({ resolver: this.resolver, trustAnchors: trust_anchor_for(this.root), now: () => NOW });
        return v.validate(qname, qtype);
    }
}

//////////////////////////////////////////////////////////// tests

interface NegativeCase {
    name: string;
    qname: string;
    ttl: number;
    minimum: string;
    shape: SoaShape;
    want?: NegativeSOA;
    hopTtls: number[];
}

const negativeCases: NegativeCase[] = [
    {
        name: 'MINIMUM below the SOA TTL bounds the negative TTL',
        qname: 'www.example.com.', ttl: 3600, minimum: '300', shape: 'signed', hopTtls: [],
        want: { zone: 'example.com.', ttl: 3600, minimum: 300, negativeTtl: 300 },
    },
    {
        name: 'SOA TTL below MINIMUM bounds the negative TTL',
        qname: 'www.example.com.', ttl: 60, minimum: '86400', shape: 'signed', hopTtls: [],
        want: { zone: 'example.com.', ttl: 60, minimum: 86400, negativeTtl: 60 },
    },
    {
        name: "after a CNAME, the terminal zone's SOA",
        qname: 'alias.example.com.', ttl: 3600, minimum: '300', shape: 'signed', hopTtls: [300],
        want: { zone: 'example.com.', ttl: 3600, minimum: 300, negativeTtl: 300 },
    },
    {
        name: 'no SOA in the answer leaves it absent',
        qname: 'www.example.com.', ttl: 0, minimum: '', shape: 'absent', hopTtls: [],
    },
    {
        name: 'an SOA whose RRSIG does not verify is not reported',
        qname: 'www.example.com.', ttl: 3600, minimum: '300', shape: 'tampered', hopTtls: [],
    },
];

describe('Result.negativeSoa (UP-025)', () => {
    it.each(negativeCases.map((c) => [c.name, c] as const))('%s', async (_name, c) => {
        const chain = new Chain(c.ttl, SOA_RDATA_PREFIX + c.minimum, c.shape);
        const res = await chain.validate(c.qname, T('AAAA'));
        // The SOA never changes the verdict.
        expect(res.verdict).toBe(Verdict.SecureNoData);
        expect(res.negativeSoa).toEqual(c.want);
        expect((res.aliases ?? []).map((a) => a.ttl)).toEqual(c.hopTtls);
    });

    it('is absent on a positive answer that carries a signed SOA', async () => {
        const chain = new Chain(3600, SOA_RDATA_PREFIX + '300', 'signed');
        chain.resolver.set('www.example.com.', T('A'), [
            ...with_sigs(chain.leaf.zone, 'www.example.com.', T('A')),
            ...with_sigs(chain.leaf.zone, 'example.com.', T('SOA')),
        ]);
        const res = await chain.validate('www.example.com.', T('A'));
        expect(res.verdict).toBe(Verdict.Secure);
        expect(res.negativeSoa).toBeUndefined();
    });
});

describe('AliasStep.ttl (UP-025)', () => {
    it('carries each CNAME hop its own TTL', async () => {
        const root = make_zone('.');
        const leaf = make_zone('example.');
        delegate(root, leaf);
        add_signed_ttl(leaf, 'www.example.', 'CNAME', 300, 'web.example.');
        add_signed_ttl(leaf, 'web.example.', 'CNAME', 120, 'host.example.');
        add_signed(leaf, 'host.example.', 'A', '192.0.2.20');

        const r = new MapResolver();
        r.set('.', T('DNSKEY'), with_sigs(root.zone, '.', T('DNSKEY')));
        r.set('example.', T('DS'), with_sigs(root.zone, 'example.', T('DS')));
        r.set('example.', T('DNSKEY'), with_sigs(leaf.zone, 'example.', T('DNSKEY')));
        r.set('www.example.', T('A'), with_sigs(leaf.zone, 'www.example.', T('CNAME')));
        r.set('web.example.', T('A'), with_sigs(leaf.zone, 'web.example.', T('CNAME')));
        r.set('host.example.', T('A'), with_sigs(leaf.zone, 'host.example.', T('A')));

        const v = new Verifier({ resolver: r, trustAnchors: trust_anchor_for(root), now: () => NOW });
        const res = await v.validate('www.example.', T('A'));
        expect(res.verdict).toBe(Verdict.Secure);
        expect((res.aliases ?? []).map((a) => a.ttl)).toEqual([300, 120]);
    });

    it("carries a DNAME hop the DNAME's TTL", async () => {
        const root = make_zone('.');
        const leaf = make_zone('example.');
        delegate(root, leaf);
        add_signed_ttl(leaf, 'sub.example.', 'DNAME', 900, 'also.example.');
        add_signed(leaf, 'foo.also.example.', 'A', '192.0.2.40');

        const r = new MapResolver();
        r.set('.', T('DNSKEY'), with_sigs(root.zone, '.', T('DNSKEY')));
        r.set('example.', T('DS'), with_sigs(root.zone, 'example.', T('DS')));
        r.set('example.', T('DNSKEY'), with_sigs(leaf.zone, 'example.', T('DNSKEY')));
        r.set('foo.sub.example.', T('A'), with_sigs(leaf.zone, 'sub.example.', T('DNAME')));
        r.set('foo.also.example.', T('A'), with_sigs(leaf.zone, 'foo.also.example.', T('A')));

        const v = new Verifier({ resolver: r, trustAnchors: trust_anchor_for(root), now: () => NOW });
        const res = await v.validate('foo.sub.example.', T('A'));
        expect(res.verdict).toBe(Verdict.Secure);
        expect(res.aliases?.map((a) => [a.type, a.ttl])).toEqual([['dname', 900]]);
    });
});
