// UF-017: a delegation whose authenticated DS RRset holds no DS the
// library can use (unknown or unimplemented algorithm, or unknown digest
// type) has no supported authentication path and is Insecure, as if the
// parent had proven that no DS exists (RFC 4035 §5.2, RFC 6840 §5.2).
// One usable DS keeps the delegation signed, and a usable DS that matches
// no key is still Bogus. Ports dnsdata-go `verifier/ds_support_test.go`.

import * as crypto from 'crypto';

import { DNSKey } from '../../src/dnssec/dnssec_rr';
import { ResourceRecord } from '../../src/zone/dns_zone';
import { ReasonCode, Verdict, VerifierNoDSError, result_error } from '../../src/verifier';
import {
    EXPIRE, INCEPTION, TTL, TYPE_A, TYPE_DNSKEY, TYPE_DS, ThreeLevelChain, ZoneSetup, add_signed, make_zone,
    new_verifier, rrset_with_sigs, sign_with, three_level_chain,
} from './key_auth_fixtures';

const CHILD_ZONE = 'other.com.';
const CHILD_NAME = 'www.other.com.';
const UNKNOWN_DS_ALGORITHM = 253; // PRIVATEDNS: no key of it can be verified
const UNIMPLEMENTED_ALGORITHM = 12; // ECC-GOST: registered, not implemented
const UNKNOWN_DIGEST_TYPE = 3; // GOST R 34.11-94: registered, not implemented
const DIGEST_SHA256 = 2;
const FAKE_KEY_BYTES = 64;

// ds_for renders a DS for key with its algorithm field and digest type
// chosen by the caller; the digest is SHA-256 over the key either way.
function ds_for(key: DNSKey, algorithm: number, digestType: number): string {
    const digest = crypto.createHash('sha256').update(Buffer.from(key.get_ds_digest_data())).digest();
    return `${key.key_tag} ${algorithm} ${digestType} ${digest.toString('hex')}`;
}

// ds_sha1 renders the SHA-1 DS for key.
function ds_sha1(key: DNSKey): string {
    const digest = crypto.createHash('sha1').update(Buffer.from(key.get_ds_digest_data())).digest();
    return `${key.key_tag} ${key.algorithm} 1 ${digest.toString('hex')}`;
}

// add_unimplemented_key adds a KSK of an algorithm the library does not
// implement to child's DNSKEY rrset, with an RRSIG over the rrset under
// it (random bytes: it cannot be checked), and returns the key.
function add_unimplemented_key(child: ZoneSetup): DNSKey {
    const keyData = crypto.randomBytes(FAKE_KEY_BYTES).toString('base64');
    const rr = child.zone.add_rr_from_parts(CHILD_ZONE, TTL, 'IN', 'DNSKEY',
        `257 3 ${UNIMPLEMENTED_ALGORITHM} ${keyData}`);
    const key = rr.get_handler() as DNSKey;
    child.zone.add_rr(new ResourceRecord(CHILD_ZONE, TTL, 'IN', 'RRSIG',
        `DNSKEY ${UNIMPLEMENTED_ALGORITHM} 2 ${TTL} ${EXPIRE} ${INCEPTION} ${key.key_tag} ${CHILD_ZONE} ` +
        crypto.randomBytes(FAKE_KEY_BYTES).toString('base64')));
    return key;
}

type DSSetup = (child: ZoneSetup) => string[];

const cases: Array<[string, DSSetup, Verdict, ReasonCode | undefined]> = [
    ['unknown algorithm only', (c) => [ds_for(c.ksk, UNKNOWN_DS_ALGORITHM, DIGEST_SHA256)],
        Verdict.Insecure, ReasonCode.DSUnsupported],
    ['unknown digest type only', (c) => [ds_for(c.ksk, c.ksk.algorithm, UNKNOWN_DIGEST_TYPE)],
        Verdict.Insecure, ReasonCode.DSUnsupported],
    ['unknown algorithm and unknown digest type', (c) => [
        ds_for(c.ksk, UNKNOWN_DS_ALGORITHM, DIGEST_SHA256),
        ds_for(c.ksk, c.ksk.algorithm, UNKNOWN_DIGEST_TYPE),
    ], Verdict.Insecure, ReasonCode.DSUnsupported],
    // The DS matches a key, but the key's algorithm cannot be verified.
    ['unimplemented key algorithm only', (c) => [
        ds_for(add_unimplemented_key(c), UNIMPLEMENTED_ALGORITHM, DIGEST_SHA256),
    ], Verdict.Insecure, ReasonCode.DSUnsupported],
    ['usable DS beside an unknown one', (c) => [
        ds_for(c.ksk, UNKNOWN_DS_ALGORITHM, DIGEST_SHA256),
        ds_for(c.ksk, c.ksk.algorithm, DIGEST_SHA256),
    ], Verdict.Secure, undefined],
    // The unknown digest type comes first and names the same key.
    ['usable DS after one of an unknown digest type', (c) => [
        ds_for(c.ksk, c.ksk.algorithm, UNKNOWN_DIGEST_TYPE),
        ds_for(c.ksk, c.ksk.algorithm, DIGEST_SHA256),
    ], Verdict.Secure, undefined],
    ['SHA-1 only', (c) => [ds_sha1(c.ksk)], Verdict.Secure, undefined],
    ['SHA-1 and SHA-256', (c) => [ds_sha1(c.ksk), ds_for(c.ksk, c.ksk.algorithm, DIGEST_SHA256)],
        Verdict.Secure, undefined],
    // RFC 4509 §3: the SHA-1 one is ignored where a SHA-256 one is there.
    ['SHA-1 beside a SHA-256 matching no key', (c) => {
        const other = make_zone(CHILD_ZONE);
        return [ds_sha1(c.ksk), ds_for(other.ksk, other.ksk.algorithm, DIGEST_SHA256)];
    }, Verdict.Bogus, ReasonCode.DSMismatch],
    // A SHA-256 one that cannot be used does not take the SHA-1 one away.
    ['SHA-1 beside a SHA-256 of an unknown algorithm', (c) => [
        ds_for(c.ksk, UNKNOWN_DS_ALGORITHM, DIGEST_SHA256), ds_sha1(c.ksk),
    ], Verdict.Secure, undefined],
    ['usable DS matching no key beside an unknown one', (c) => {
        const other = make_zone(CHILD_ZONE);
        return [
            ds_for(c.ksk, UNKNOWN_DS_ALGORITHM, DIGEST_SHA256),
            ds_for(other.ksk, other.ksk.algorithm, DIGEST_SHA256),
        ];
    }, Verdict.Bogus, ReasonCode.DSMismatch],
];

// delegate_with puts the DS values under CHILD_ZONE into com., signs the
// DS rrset once, and answers the child's questions from child.
function delegate_with(c: ThreeLevelChain, child: ZoneSetup, dses: string[]): void {
    for (const ds of dses) c.com.zone.add_rr_from_parts(CHILD_ZONE, TTL, 'IN', 'DS', ds);
    sign_with(c.com.zone, CHILD_ZONE, TYPE_DS, c.com.ksk);
    add_signed(child.zone, CHILD_NAME, '192.0.2.20', child.ksk);
    c.resolver.set(CHILD_ZONE, TYPE_DS, rrset_with_sigs(c.com.zone, CHILD_ZONE, TYPE_DS));
    c.resolver.set(CHILD_ZONE, TYPE_DNSKEY, rrset_with_sigs(child.zone, CHILD_ZONE, TYPE_DNSKEY));
    c.resolver.set(CHILD_NAME, TYPE_A, rrset_with_sigs(child.zone, CHILD_NAME, TYPE_A));
}

describe('a DS RRset without a usable DS (UF-017)', () => {
    it.each(cases)('%s', async (_name, setup, verdict, code) => {
        const c = three_level_chain();
        const child = make_zone(CHILD_ZONE);
        delegate_with(c, child, setup(child));

        const res = await new_verifier(c.resolver, c.root.ksk).validate(CHILD_NAME, TYPE_A);

        expect([res.verdict, res.reasonCode]).toEqual([verdict, code]);
        if (verdict !== Verdict.Insecure) return;
        expect(res.insecureAt).toBe(CHILD_ZONE);
        expect(res.insecureReason).toBeTruthy();
        expect(result_error(res)).toBeInstanceOf(VerifierNoDSError);
    });
});
