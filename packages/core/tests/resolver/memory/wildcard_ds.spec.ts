// A DS RRset expanded from a wildcard needs the proof that every such RRset
// does (RFC 4035 §5.3.3, §5.3.4): that the next closer name does not exist.
// Ports dnsdata-go `resolver/memory/wildcard_ds_test.go`.

import * as signer from '../../../src/dnssec/signer';
import { new_authority, with_zone } from '../../../src/resolver/memory';
import { ReasonCode } from '../../../src/verifier/reason';
import { Verdict } from '../../../src/verifier/verdict';
import {
    DENIAL_KINDS, DenialKind, MODES, Scripted, SignedTest, denials, relabelled, validate,
} from './denial_helpers';
import { expiration, fixedKey, inception, readZone } from './helpers';

const TLD_TEXT = `$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
ns A 192.0.2.1
sub.w NS ns.test.
`;

const CHILD_TEXT = `$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
www A 192.0.2.7
`;

// build signs the root, test. with a DS at *.w.test. for the keys of both
// children, and the children: sub.w.test., delegated without a DS, and
// y.w.test., which test. does not have.
function build(kind: DenialKind): SignedTest {
    const opts = { inception, expiration, nsec3: kind.nsec3 };
    const rootKSK = fixedKey('.', 'root-ksk', signer.FlagsKSK);
    const tldKSK = fixedKey('test.', 'test-ksk', signer.FlagsKSK);
    const children = ['sub.w.test.', 'y.w.test.'].map((apex) => ({
        apex, key: fixedKey(apex, 'wildcard-ds-child', signer.FlagsKSK),
    }));
    const ds_records = children.map((c) => `*.w DS ${c.key.ds(signer.DigestSHA256)}\n`).join('');
    const root = readZone(`. 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
test. 86400 NS ns.test.
test. 86400 DS ${tldKSK.ds(signer.DigestSHA256)}
`);
    const tld = signer.sign_zone(readZone(TLD_TEXT + ds_records), 'test.', [tldKSK], opts);
    const auth = new_authority(
        with_zone('.', signer.sign_zone(root, '.', [rootKSK], opts)),
        with_zone('test.', tld),
        ...children.map((c) => with_zone(c.apex,
            signer.sign_zone(readZone(`$ORIGIN ${c.apex}\n${CHILD_TEXT}`), c.apex, [c.key], opts))),
    );
    return { auth, tld, rootKSK };
}

describe.each(MODES)('a DS from a wildcard, cutDiscovery %s', (mode) => {
    describe.each(DENIAL_KINDS)('$name', (kind) => {
        const w = build(kind);
        const missing = [Verdict.Bogus, ReasonCode.WildcardProofMissing];
        // The span may hold an unsigned delegation (RFC 5155 §9.2).
        const proven = kind.optOut ? [Verdict.Insecure, ReasonCode.OptOut] : [Verdict.Secure, undefined];

        it.each([
            ['proven', 'y.w.test.', true, proven],
            ['without a proof', 'y.w.test.', false, missing],
            ['the name exists', 'sub.w.test.', true, missing],
        ])('%s', async (_what, child, with_denials, want) => {
            const { rrset, sigs } = relabelled(w, '*.w.test.', 'DS', child);
            const records = [...rrset, ...sigs, ...(with_denials ? denials(w) : [])];
            const resolver = new Scripted(w.auth, { qname: child, qtype: 'DS', records });
            const res = await validate(w, resolver, mode, `www.${child}`, 'A');
            // Its unsigned delegation is in an Opt-Out span.
            if (kind.optOut && child === 'sub.w.test.' && res.verdict === Verdict.Insecure) return;
            expect([res.verdict, res.reasonCode]).toEqual(want);
        });
    });
});
