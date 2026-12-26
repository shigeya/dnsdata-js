// A wildcard RRset answers a name only when the next closer name does not
// exist (RFC 4035 §5.3.4, RFC 5155 §8.8). The tests here present the
// zone's own wildcard RRset, relabelled, at names it must not answer,
// together with every denial record of the zone, and check that the
// answers a wildcard may give still validate.
// Ports dnsdata-go `resolver/memory/wildcard_proof_test.go`.

import * as signer from '../../../src/dnssec/signer';
import { new_authority, with_zone } from '../../../src/resolver/memory';
import { ReasonCode } from '../../../src/verifier/reason';
import { Verdict } from '../../../src/verifier/verdict';
import { ResourceRecord } from '../../../src/zone/dns_zone';
import {
    DENIAL_KINDS, DenialKind, MODES, NSEC3_KIND, NSEC_KIND, SignedTest, denials, relabelled, run_script, validate,
} from './denial_helpers';
import { expiration, fixedKey, inception, readZone } from './helpers';

// Every RRset of test. has an RRSIG by each of the two ZSKs of build.
const SIGS_PER_RRSET = 2;

const ZONE_TEXT = `$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
ns A 192.0.2.1
* A 192.0.2.99
same A 192.0.2.99
sub A 192.0.2.2
x.ent A 192.0.2.3
*.wc CNAME ns.test.
sub.wc A 192.0.2.4
x.ent.wc A 192.0.2.5
*.wd DNAME same.test.
sub.wd A 192.0.2.6
x.ent.wd A 192.0.2.7
`;

const ROOT_WILDCARD_TEXT = `. 86400 SOA ns.host. hostmaster.host. 1 1800 900 604800 86400
. 86400 NS ns.host.
ns.host. 86400 A 192.0.2.1
*. 86400 A 192.0.2.99
`;

// build signs the root and test., the latter with two ZSKs so that every
// RRset of test. has two valid RRSIGs.
function build(kind: DenialKind): SignedTest {
    const opts = { inception, expiration, nsec3: kind.nsec3 };
    const rootKSK = fixedKey('.', 'root-ksk', signer.FlagsKSK);
    const tldKeys = [
        fixedKey('test.', 'test-ksk', signer.FlagsKSK),
        fixedKey('test.', 'wildcard-zsk-1', signer.FlagsZSK),
        fixedKey('test.', 'wildcard-zsk-2', signer.FlagsZSK),
    ];
    const root = readZone(`. 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
test. 86400 NS ns.test.
test. 86400 DS ${tldKeys[0].ds(signer.DigestSHA256)}
`);
    const tld = signer.sign_zone(readZone(ZONE_TEXT), 'test.', tldKeys, opts);
    const auth = new_authority(
        with_zone('.', signer.sign_zone(root, '.', [rootKSK], opts)),
        with_zone('test.', tld),
    );
    return { auth, tld, rootKSK };
}

// SigFields are the fields of an RRSIG a test replaces.
interface SigFields {
    readonly labels: number;
    readonly keyTag?: number;
    readonly signer?: string;
}

// broken_sig is sig with fields replaced, so that it no longer verifies.
function broken_sig(sig: ResourceRecord, fields: SigFields): ResourceRecord {
    const [type, algorithm, , ttl, expire, from, tag, by, ...rest] = sig.value.split(/\s+/);
    const value = [type, algorithm, fields.labels, ttl, expire, from,
        fields.keyTag ?? tag, fields.signer ?? by, ...rest].join(' ');
    return new ResourceRecord(sig.label, sig.ttl, 'IN', 'RRSIG', value);
}

// with_broken lists the answer alone and with one broken RRSIG before and
// after the valid ones, for each of variants.
function with_broken(rrset: ResourceRecord[], sigs: ResourceRecord[],
                     variants: readonly SigFields[]): Array<[string, ResourceRecord[]]> {
    return [
        ['alone', [...rrset, ...sigs]],
        ...variants.flatMap((fields): Array<[string, ResourceRecord[]]> => {
            const broken = broken_sig(sigs[0], fields);
            const what = JSON.stringify(fields);
            return [
                [`broken first ${what}`, [...rrset, broken, ...sigs]],
                [`broken last ${what}`, [...rrset, ...sigs, broken]],
            ];
        }),
    ];
}

describe.each(MODES)('wildcard proof, cutDiscovery %s', (mode) => {
    describe.each(DENIAL_KINDS)('$name', (kind) => {
        const w = build(kind);

        // A wildcard RRset at a name whose next closer name exists, as a
        // record of its own (sub) or as an empty non-terminal (ent),
        // directly and through a CNAME and a DNAME hop. The broken RRSIG's
        // Labels field is one more than the wildcard's own: the next closer
        // name taken from it is one label too long.
        it.each([
            ['x.sub.test.', '*.test.', 'x.sub.test.', 'A', 2],
            ['x.ent.test.', '*.test.', 'x.ent.test.', 'A', 2],
            ['ent.test.', '*.test.', 'ent.test.', 'A', 2],
            ['y.sub.wc.test.', '*.wc.test.', 'y.sub.wc.test.', 'CNAME', 3],
            ['x.ent.wc.test.', '*.wc.test.', 'x.ent.wc.test.', 'CNAME', 3],
            ['q.y.sub.wd.test.', '*.wd.test.', 'y.sub.wd.test.', 'DNAME', 3],
            ['x.ent.wd.test.', '*.wd.test.', 'ent.wd.test.', 'DNAME', 3],
        ])('%s is not Secure with %s at %s (%s)', async (qname, wildcard, owner, rrtype, labels) => {
            const { rrset, sigs } = relabelled(w, wildcard, rrtype, owner, SIGS_PER_RRSET);
            const variants = [{ labels }, { labels, keyTag: 1 }, { labels, signer: 'other.test.' }];
            for (const [what, records] of with_broken(rrset, sigs, variants)) {
                const res = await run_script(w, mode,
                    { qname, qtype: 'A', records: [...records, ...denials(w)], dsRecords: [] });
                if (kind.optOut) {
                    // An Opt-Out span makes some of these Insecure.
                    expect([what, res.verdict]).not.toEqual([what, Verdict.Secure]);
                } else {
                    expect([what, res.verdict, res.reasonCode])
                        .toEqual([what, Verdict.Bogus, ReasonCode.WildcardProofMissing]);
                }
            }
        });

        // What a wildcard may answer, and the denials next to it, as the
        // authority gives them. Under Opt-Out a name that does not exist is
        // Insecure (RFC 5155 §9.2).
        it.each([
            ['y.test.', 'A', Verdict.Secure, '*.test.', false],
            ['a.b.test.', 'A', Verdict.Secure, '*.test.', false],
            ['x.ent.test.', 'A', Verdict.Secure, undefined, true],
            ['sub.test.', 'A', Verdict.Secure, undefined, true],
            ['y.test.', 'MX', Verdict.SecureNoData, undefined, false],
            ['a.b.test.', 'MX', Verdict.SecureNoData, undefined, false],
            ['ent.test.', 'A', Verdict.SecureNoData, undefined, true],
            ['x.sub.test.', 'A', Verdict.SecureNXDomain, undefined, false],
        ])('still validates %s %s', async (qname, qtype, verdict, source, exists) => {
            const res = await validate(w, w.auth, mode, qname, qtype);
            const want = kind.optOut && !exists ? [Verdict.Insecure, undefined] : [verdict, source];
            expect([res.verdict, res.wildcard?.source]).toEqual(want);
        });

        // The Labels field does not count a leading asterisk label
        // (RFC 4034 §3.1.3), so the wildcard's own RRset is not a
        // synthesised one.
        it.each([['*.test.', 'A'], ['*.wc.test.', 'CNAME']])('validates the wildcard itself, %s %s', async (qname, qtype) => {
            const res = await validate(w, w.auth, mode, qname, qtype);
            expect([res.verdict, res.wildcard]).toEqual([Verdict.Secure, undefined]);
        });
    });

    describe.each([NSEC_KIND, NSEC3_KIND])('$name, without opt-out', (kind) => {
        const w = build(kind);

        // A wildcard CNAME and DNAME whose next closer name is absent.
        it.each([
            ['a.b.wc.test.', '*.wc.test.', 'a.b.wc.test.', 'CNAME'],
            ['q.a.b.wd.test.', '*.wd.test.', 'a.b.wd.test.', 'DNAME'],
        ])('%s follows %s at %s (%s)', async (qname, wildcard, owner, rrtype) => {
            const { rrset, sigs } = relabelled(w, wildcard, rrtype, owner, SIGS_PER_RRSET);
            for (const [what, records] of with_broken(rrset, sigs, [{ labels: 3 }])) {
                const res = await run_script(w, mode, { qname, qtype: 'A', records: [...records, ...denials(w)] });
                const hops = (res.aliases ?? []).map((a) => [a.verdict, a.wildcard?.source]);
                expect([what, hops]).toEqual([what, [[Verdict.Secure, wildcard]]]);
            }
        });

        it('takes the wildcard from the RRSIGs that verify only', async () => {
            const { rrset, sigs } = relabelled(w, '*.test.', 'A', 'a.b.test.', SIGS_PER_RRSET);
            const answers = [
                ...with_broken(rrset, sigs, [{ labels: 0 }, { labels: 2 }, { labels: 3 }]),
                ['one valid RRSIG', [...rrset, sigs[0]]] as [string, ResourceRecord[]],
            ];
            for (const [what, records] of answers) {
                const res = await run_script(w, mode,
                    { qname: 'a.b.test.', qtype: 'A', records: [...records, ...denials(w)] });
                expect([what, res.verdict, res.wildcard?.source]).toEqual([what, Verdict.Secure, '*.test.']);
            }
        });

        // same.test. has the wildcard's data and an RRSIG of its own.
        it('does not take an RRset signed at its own name for a synthesised one', async () => {
            const own = relabelled(w, 'same.test.', 'A', 'same.test.', SIGS_PER_RRSET);
            const wild = relabelled(w, '*.test.', 'A', 'same.test.', SIGS_PER_RRSET);
            for (const sigs of [[...own.sigs, ...wild.sigs], [...wild.sigs, ...own.sigs]]) {
                const res = await run_script(w, mode,
                    { qname: 'same.test.', qtype: 'A', records: [...own.rrset, ...sigs, ...denials(w)] });
                expect([res.verdict, res.wildcard]).toEqual([Verdict.Secure, undefined]);
            }
        });

        it('needs the proof for a name with a leading asterisk label', async () => {
            const res = await validate(w, w.auth, mode, '*.b.test.', 'A');
            expect([res.verdict, res.wildcard?.source]).toEqual([Verdict.Secure, '*.test.']);
            for (const owner of ['*.sub.test.', '*.ent.test.']) {
                const { rrset, sigs } = relabelled(w, '*.test.', 'A', owner, SIGS_PER_RRSET);
                const replayed = await run_script(w, mode,
                    { qname: owner, qtype: 'A', records: [...rrset, ...sigs, ...denials(w)], dsRecords: [] });
                expect([owner, replayed.verdict]).toEqual([owner, Verdict.Bogus]);
            }
        });

        // A wildcard just below the root of a private hierarchy, whose
        // owner is "*.".
        it.each([
            ['foo.', '*.'], ['a.foo.', '*.'], ['*.', undefined], ['ns.host.', undefined],
        ])('validates %s next to a wildcard below the root', async (qname, source) => {
            const rootKSK = fixedKey('.', 'root-ksk', signer.FlagsKSK);
            const root = signer.sign_zone(readZone(ROOT_WILDCARD_TEXT), '.', [rootKSK],
                { inception, expiration, nsec3: kind.nsec3 });
            const auth = new_authority(with_zone('.', root));
            const res = await validate({ auth, tld: root, rootKSK }, auth, mode, qname, 'A');
            expect([res.verdict, res.wildcard?.source]).toEqual([Verdict.Secure, source]);
        });
    });
});
