// A child zone's operator signs data at names outside the child with the
// child's own key, and sets the RRSIG Labels field so that the owner
// RFC 4035 §5.3.2 rebuilds is a wildcard above the child: the shape of
// "Mind the Gap" (arXiv 2512.11431). The verifier must not accept it
// (draft-zhang-dnssec-wildcard-validation-03 §4.1), and the honest
// answers around it must still validate.
// Ports dnsdata-go `resolver/memory/signer_containment_test.go`.

import * as signer from '../../../src/dnssec/signer';
import { DNSSecZone } from '../../../src/dnssec/dnssec_zone';
import { equal_canonical_names } from '../../../src/dnssec/dnssec_util';
import { Authority, new_authority, with_zone } from '../../../src/resolver/memory';
import { ResolverResponse } from '../../../src/resolver/response';
import { RRTypeName, StringToRRType } from '../../../src/types/dns_type_table';
import { Cache, MemoryCache } from '../../../src/verifier/cache';
import { CutDiscovery } from '../../../src/verifier/cut';
import { ReasonCode } from '../../../src/verifier/reason';
import { Resolver } from '../../../src/verifier/resolver';
import { Result } from '../../../src/verifier/result';
import { Verdict } from '../../../src/verifier/verdict';
import { Verifier } from '../../../src/verifier/verifier';
import { ResourceRecord } from '../../../src/zone/dns_zone';
import { expiration, fixedKey, inception, now, readZone, sign } from './helpers';

const T = (name: string): number => StringToRRType(name);
const PARENT = 'p.test.';
const CHILD = 'a.p.test.';
const TTL = 3600;
const TLSA = '3 1 1 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20';
const MODES: readonly CutDiscovery[] = ['label', 'signer'];

// Containment is the hierarchy . → test. → p.test. → a.p.test., each
// zone signed with NSEC by one key.
interface Containment {
    auth: Authority;
    rootKSK: signer.Key;
    child: signer.Key;
}

function build_containment(): Containment {
    const rootKSK = fixedKey('.', 'root-ksk', signer.FlagsKSK);
    const tldKSK = fixedKey('test.', 'contain-test-ksk', signer.FlagsKSK);
    const parentKSK = fixedKey(PARENT, 'contain-parent-ksk', signer.FlagsKSK);
    const child = fixedKey(CHILD, 'contain-child-ksk', signer.FlagsKSK);
    const root = readZone(`. 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
test. 86400 NS ns.test.
test. 86400 DS ${tldKSK.ds(signer.DigestSHA256)}
`);
    const tld = readZone(`$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
ns A 192.0.2.53
* TXT "wildcard below the test. apex"
p NS ns.p.test.
p DS ${parentKSK.ds(signer.DigestSHA256)}
ns.p A 192.0.2.54
`);
    const parent = readZone(`$ORIGIN p.test.
$TTL 3600
@ SOA ns.p.test. hostmaster.p.test. 1 7200 3600 1209600 300
@ NS ns.p.test.
ns A 192.0.2.54
real A 192.0.2.30
*.w A 192.0.2.20
*.w TXT "parent wildcard"
*.w TLSA ${TLSA}
a NS ns.a.p.test.
a DS ${child.ds(signer.DigestSHA256)}
ns.a A 192.0.2.55
`);
    const childZone = readZone(`$ORIGIN a.p.test.
$TTL 3600
@ SOA ns.a.p.test. hostmaster.a.p.test. 1 7200 3600 1209600 300
@ NS ns.a.p.test.
ns A 192.0.2.55
www A 192.0.2.40
x CNAME n.p.test.
`);
    const auth = new_authority(
        with_zone('.', sign(root, '.', [rootKSK], inception, expiration)),
        with_zone('test.', sign(tld, 'test.', [tldKSK], inception, expiration)),
        with_zone(PARENT, sign(parent, PARENT, [parentKSK], inception, expiration)),
        with_zone(CHILD, sign(childZone, CHILD, [child], inception, expiration)),
    );
    return { auth, rootKSK, child };
}

const FORGED_VALUES: ReadonlyMap<number, string> = new Map([
    [T('A'), '203.0.113.66'],
    [T('TXT'), '"forged"'],
    [T('TLSA'), '3 1 1 ' + '66'.repeat(32)],
]);

// forged_rrset is one record at owner and its RRSIG by the child's key,
// with the given Labels field; the signature is sound for the owner the
// Labels field rebuilds.
function forged_rrset(c: Containment, owner: string, qtype: number, labels: number): ResourceRecord[] {
    const rr = new ResourceRecord(owner, TTL, 'IN', RRTypeName(qtype), FORGED_VALUES.get(qtype) ?? '');
    const zone = new DNSSecZone();
    zone.add_rr(rr);
    const sig = zone.sign_rr(owner, TTL, qtype, c.child.signing_key(),
        inception.getTime() / 1000, expiration.getTime() / 1000, labels);
    if (sig === null) throw new Error(`nothing to sign at ${owner}`);
    return [rr, sig];
}

// Injecting answers (qname, qtype) with the authority's own answer (the
// NXDOMAIN and its signed NSEC records) plus extra, with RCODE 0;
// everything else as the authority does.
class Injecting implements Resolver {
    constructor(private readonly c: Containment, private readonly qname: string, private readonly qtype: number,
                private readonly extra: readonly ResourceRecord[], private readonly withChildKey = false) {}

    async query(name: string, qtype: number, signal?: AbortSignal): Promise<ResolverResponse> {
        const resp = await this.c.auth.query(name, qtype, signal);
        if (!equal_canonical_names(name, this.qname) || qtype !== this.qtype) return resp;
        const keys = this.withChildKey ? (await this.c.auth.query(CHILD, T('DNSKEY'), signal)).records : [];
        return { ...resp, rcode: 0, records: [...resp.records, ...this.extra, ...keys] };
    }
}

function contain_verifier(c: Containment, resolver: Resolver, mode: CutDiscovery, cache?: Cache): Verifier {
    return new Verifier({
        resolver, trustAnchors: signer.root_anchors(c.rootKSK), now: () => now,
        zoneHandlers: true, cutDiscovery: mode, cache,
    });
}

// child_checks lists the child's RRSIGs at qname that any step of the
// chain checked.
function child_checks(res: Result, qname: string): string[] {
    return res.chain.flatMap((step) => (step.signatures ?? [])
        .filter((s) => equal_canonical_names(s.signer, CHILD) && equal_canonical_names(s.name, qname))
        .map((s) => `${step.zone}: ${s.result}`));
}

describe.each(MODES)('signer containment, cutDiscovery %s', (mode) => {
    const c = build_containment();

    // Wildcards (below an apex and deeper), apexes, the root, and names in
    // both zones. An RRSIG over a wildcard owner itself and over a DS is
    // covered in tests/dnssec/containment.spec.ts.
    it.each([
        ['www.a.p.test.', 'A', Verdict.Secure, undefined],
        ['real.p.test.', 'A', Verdict.Secure, undefined],
        ['q.w.p.test.', 'A', Verdict.Secure, '*.w.p.test.'],
        ['q.w.p.test.', 'TXT', Verdict.Secure, '*.w.p.test.'],
        ['_25._tcp.q.w.p.test.', 'TLSA', Verdict.Secure, '*.w.p.test.'],
        ['q.test.', 'TXT', Verdict.Secure, '*.test.'],
        [PARENT, 'SOA', Verdict.Secure, undefined],
        [CHILD, 'SOA', Verdict.Secure, undefined],
        ['.', 'SOA', Verdict.Secure, undefined],
        ['.', 'DNSKEY', Verdict.Secure, undefined],
        ['n.p.test.', 'A', Verdict.SecureNXDomain, undefined],
        ['x.a.p.test.', 'A', Verdict.SecureNXDomain, undefined],
    ])('still validates %s %s', async (qname, qtype, verdict, wildcard) => {
        const res = await contain_verifier(c, c.auth, mode).validate(qname, T(qtype));
        expect([res.verdict, res.wildcard?.source]).toEqual([verdict, wildcard]);
    });

    // The child's key over a name in the parent, rebuilt as *.p.test.,
    // next to the parent's real NSEC. Only the zone's own RRSIGs are
    // checked, so a name the parent does not hold has no RRSIG at all;
    // real.p.test. keeps the parent's, which no longer covers the RRset
    // the forged record joined.
    describe.each([
        ['n.p.test.', 'A', ReasonCode.NoRRSIG],
        ['n.p.test.', 'TXT', ReasonCode.NoRRSIG],
        ['_25._tcp.n.p.test.', 'TLSA', ReasonCode.NoRRSIG],
        ['real.p.test.', 'A', ReasonCode.SigInvalid],
    ])('%s %s signed by the child', (qname, qtype, code) => {
        const forged = forged_rrset(c, qname, T(qtype), 2);

        async function expect_rejected(v: Verifier): Promise<void> {
            const res = await v.validate(qname, T(qtype));
            expect([res.verdict, res.reasonCode]).toEqual([Verdict.Bogus, code]);
            expect(child_checks(res, qname)).toEqual([]);
        }

        it('is Bogus', async () => {
            await expect_rejected(contain_verifier(c, new Injecting(c, qname, T(qtype), forged), mode));
        });

        it('is Bogus with the child\'s DNSKEY RRset in the answer', async () => {
            await expect_rejected(contain_verifier(c, new Injecting(c, qname, T(qtype), forged, true), mode));
        });

        it('is Bogus with a cache that holds the child\'s keys', async () => {
            const cache = new MemoryCache();
            const warm = await contain_verifier(c, c.auth, mode, cache).validate('www.a.p.test.', T('A'));
            expect(warm.verdict).toBe(Verdict.Secure);
            await expect_rejected(contain_verifier(c, new Injecting(c, qname, T(qtype), forged), mode, cache));
        });
    });

    it('is Bogus when reached through a CNAME in the child', async () => {
        const forged = forged_rrset(c, 'n.p.test.', T('A'), 2);
        const res = await contain_verifier(c, new Injecting(c, 'n.p.test.', T('A'), forged), mode)
            .validate('x.a.p.test.', T('A'));
        expect([res.verdict, res.reasonCode]).toEqual([Verdict.Bogus, ReasonCode.NoRRSIG]);
        expect(child_checks(res, 'n.p.test.')).toEqual([]);
    });

    // The child's key over a name in the child itself, with Labels 1, so
    // the rebuilt owner is *.test., which lies above the child (and exists
    // in test.).
    it.each(['A', 'TXT'])('is Bogus for a wildcard above the child\'s own zone (%s)', async (qtype) => {
        const forged = forged_rrset(c, 'n.a.p.test.', T(qtype), 1);
        const res = await contain_verifier(c, new Injecting(c, 'n.a.p.test.', T(qtype), forged), mode)
            .validate('n.a.p.test.', T(qtype));
        expect(res.verdict).toBe(Verdict.Bogus);
    });
});
