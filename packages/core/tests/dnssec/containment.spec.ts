// An RRSIG whose rebuilt owner is not at or below its signer does not
// authenticate the RRset, however sound the signature.
// Ports dnsdata-go `dnssec/containment_test.go`.

import * as crypto from 'crypto';

import { DNSSecZone, KeyVerifyMode } from '../../src/dnssec/dnssec_zone';
import { RRSig } from '../../src/dnssec/dnssec_rr';
import { signer_contains } from '../../src/dnssec/dnssec_util';
import { SigStatus } from '../../src/dnssec/sigcheck';
import * as signer from '../../src/dnssec/signer';
import { registerAllHandlers } from '../../src/index';
import { StringToRRType } from '../../src/types/dns_type_table';

const TYPE_A = StringToRRType('A');
const TTL = 300;
const INCEPTION = Date.UTC(2026, 0, 1) / 1000;
const EXPIRE = Date.UTC(2036, 0, 1) / 1000;
const ALG_ECDSAP256SHA256 = 13;

beforeAll(() => registerAllHandlers());

// CASES are the rows of draft-zhang-dnssec-wildcard-validation-03
// Appendix A, with the received owner, the Signer's Name and the RRSIG
// Labels field, and whether the RRSIG may authenticate the RRset (§4.1,
// Appendix B; RFC 4035 §5.3.1 for an owner outside the signer and for
// Labels above the owner's label count).
const CASES: ReadonlyArray<readonly [string, string, string, number, boolean]> = [
    ['exact owner', 'a.c.example.', 'c.example.', 3, true],
    ['wildcard below the signer', 'a.c.example.', 'c.example.', 2, true],
    ['deeper wildcard below the signer', 'a.b.c.example.', 'c.example.', 2, true],
    ['wildcard below a higher signer', 'a.c.example.', 'example.', 1, true],
    ['wildcard above the signer', 'a.c.example.', 'c.example.', 1, false],
    ['root wildcard from a lower signer', 'a.c.example.', 'c.example.', 0, false],
    ['labels above the owner', 'a.c.example.', 'c.example.', 4, false],
    ['wildcard owner queried as itself', '*.c.example.', 'c.example.', 2, true],
    ['wildcard directly below the apex', 'x.example.', 'example.', 1, true],
    ['asterisk-named apex, exact', '*.example.', '*.example.', 1, true],
    ['asterisk-named apex, synthesis from it', 'x.*.example.', '*.example.', 1, false],
    ['asterisk-named apex, wildcard below it', 'x.*.example.', '*.example.', 2, true],
    ['root apex', '.', '.', 0, true],
    ['root wildcard', 'host.', '.', 0, true],
    ['parent-side name', 'child.example.', 'example.', 2, true],
    ['owner outside the signer', 'n.p.test.', 'a.p.test.', 2, false],
    ['owner beside the signer, exact labels', 'n.p.test.', 'a.p.test.', 3, false],
    ['wildcard above the signer\'s own zone', 'n.a.p.test.', 'a.p.test.', 1, false],
    ['signer in other case', 'www.Example.', 'EXAMPLE.', 2, true],
];

// SIGNABLE_CASES leaves out the rows whose rebuilt owner is "*.", the
// wildcard directly below the root, which create_digest_target does not
// encode; signer_contains covers them below.
const SIGNABLE_CASES = CASES.filter(([, owner, , labels]) => labels > 0 || owner === '.');

// containment_zone holds one P-256 key at signer_name and one A record
// at owner, signed with the given Labels field (the digest is the one
// RFC 4035 §5.3.2 rebuilds from it, so the signature itself is sound).
function containment_zone(owner: string, signer_name: string, labels: number): { zone: DNSSecZone; sig: RRSig } {
    const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const key = signer.new_key(signer_name, signer.FlagsKSK, ALG_ECDSAP256SHA256, privateKey);
    const zone = new DNSSecZone();
    zone.add_rr(key.dnskey_record(TTL));
    zone.add_rr_from_parts(owner, TTL, 'IN', 'A', '192.0.2.1');
    const rr = zone.sign_rr(owner, TTL, TYPE_A, key.signing_key(), INCEPTION, EXPIRE, labels);
    if (rr === null) throw new Error(`nothing to sign at ${owner}`);
    zone.add_rr(rr);
    return { zone, sig: zone.handler(rr) as RRSig };
}

describe('DNSSecZone.check_rrsig, signer containment', () => {
    it.each(SIGNABLE_CASES)('%s: %s by %s, labels %d', (_name, owner, signer_name, labels, ok) => {
        const { zone, sig } = containment_zone(owner, signer_name, labels);
        expect(sig.labels).toBe(labels);

        const got = zone.check_rrsig(owner, TYPE_A, sig, KeyVerifyMode.None);

        expect(got.status).toBe(ok ? SigStatus.Verified : SigStatus.Invalid);
        expect(got.error).toBeUndefined();
        expect(zone.verify_rrsig(owner, TYPE_A, sig, KeyVerifyMode.None)).toBe(ok);
        expect(zone.verify_rrset(owner, TYPE_A, KeyVerifyMode.None)).toBe(ok);
    });
});

describe('signer_contains', () => {
    it.each(CASES)('%s: %s by %s, labels %d', (_name, owner, signer_name, labels, ok) => {
        expect(signer_contains(owner, signer_name, labels)).toBe(ok);
    });
});

describe('DNSSecZone.find_rrsigs, signer filter', () => {
    it('compares names as DNS names (RFC 4343), not as strings', () => {
        const { zone } = containment_zone('www.example.', 'Example.', 2);
        for (const filter of ['example.', 'EXAMPLE.', 'Example.', 'example']) {
            expect(zone.find_rrsigs('www.example.', TYPE_A, filter)).toHaveLength(1);
        }
        expect(zone.find_rrsigs('www.example.', TYPE_A, 'other.example.')).toHaveLength(0);
        expect(zone.verify_rrset('www.example.', TYPE_A, KeyVerifyMode.None, 'example.')).toBe(true);
    });
});
