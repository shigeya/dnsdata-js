// What a VerifiedSignatures remembers, and that nothing else is taken for it.
// Ports dnsdata-go `dnssec/verified_signatures_test.go`.

import * as crypto from 'crypto';
import { DNSSecUnsupportedAlgorithmError } from '../../src/dns_exception';
import { DNSKey, RRSig } from '../../src/dnssec/dnssec_rr';
import { DNSSecZone, KeyVerifyMode } from '../../src/dnssec/dnssec_zone';
import { register_dnssec_handlers_into } from '../../src/dnssec/handlers';
import { SigStatus, verify_with_any } from '../../src/dnssec/sigcheck';
import { MAX_VERIFIED_SIGNATURES, VerifiedSignatures, name_of_signature } from '../../src/dnssec/verified_signatures';
import { StringToRRType } from '../../src/types/dns_type_table';
import { Registry } from '../../src/zone/registry';

const TYPE_A = StringToRRType('A');

// SignedData is data with a signature over it under key.
interface SignedData {
    readonly key: DNSKey;
    readonly data: Uint8Array;
    readonly signature: Uint8Array;
}

const from_base64url = (text: string | undefined): Buffer =>
    Buffer.from((text ?? '').replace(/-/g, '+').replace(/_/g, '/'), 'base64');

// key_of returns a new key of the DNSSEC algorithm, with its private key.
function key_of(algorithm: number): DNSKey {
    const pair = (): { publicKey: crypto.KeyObject; privateKey: crypto.KeyObject } => {
        switch (algorithm) {
        case 13: return crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
        case 14: return crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
        case 15: return crypto.generateKeyPairSync('ed25519');
        case 16: return crypto.generateKeyPairSync('ed448');
        default: return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
        }
    };
    const { publicKey, privateKey } = pair();
    const jwk = publicKey.export({ format: 'jwk' }) as Record<string, string>;
    const [e, n, x, y] = [jwk.e, jwk.n, jwk.x, jwk.y].map(from_base64url);
    const data = jwk.kty === 'RSA' ? Buffer.concat([Buffer.of(e.length), e, n]) : Buffer.concat([x, y]);
    const key = new DNSKey(null, 256, 3, algorithm, new Uint8Array(data));
    key.set_private_key(privateKey);
    return key;
}

const signed = (key: DNSKey, text: string): SignedData => {
    const data = new Uint8Array(Buffer.from(text));
    return { key, data, signature: key.sign(data) };
};
const verify = (v: VerifiedSignatures, d: SignedData): boolean => v.verify_with(d.data, d.signature)(d.key);
const other_key = (algorithm: number, data: Uint8Array): DNSKey => new DNSKey(null, 256, 3, algorithm, data);
const digest_of = (data: Uint8Array): Uint8Array => crypto.createHash('sha256').update(data).digest();

function flipped(octets: Uint8Array, bit: number): Uint8Array {
    return octets.map((octet, i) => (i === bit >> 3 ? octet ^ (1 << (bit & 7)) : octet));
}

const bits = (octets: Uint8Array): number[] => Array.from({ length: octets.length * 8 }, (_, i) => i);

let computed: jest.SpyInstance;
beforeEach(() => { computed = jest.spyOn(DNSKey.prototype, 'verify'); });
afterEach(() => { computed.mockRestore(); });

describe('VerifiedSignatures', () => {
    it.each([5, 7, 8, 10, 13, 14, 15, 16])('computes a signature that verifies once, algorithm %d', (algorithm) => {
        const d = signed(key_of(algorithm), 'data');
        const v = new VerifiedSignatures();
        expect([verify(v, d), verify(v, d), verify(v, d)]).toEqual([true, true, true]);
        expect(v.size).toBe(1);
        expect(computed).toHaveBeenCalledTimes(1);
    });

    // Every bit of the key, the data and the signature, and every
    // algorithm, counts: what differs in one is computed.
    it.each([8, 13, 15])('does not take other content for one held, algorithm %d', (algorithm) => {
        const d = signed(key_of(algorithm), 'some data');
        const v = new VerifiedSignatures();
        expect(verify(v, d)).toBe(true);
        const others: Array<readonly [string, SignedData]> = [
            ...bits(d.key.key_data).map((bit) =>
                [`bit ${bit} of the key`, { ...d, key: other_key(algorithm, flipped(d.key.key_data, bit)) }] as const),
            ...bits(d.data).map((bit) => [`bit ${bit} of the data`, { ...d, data: flipped(d.data, bit) }] as const),
            ...bits(d.signature).map((bit) =>
                [`bit ${bit} of the signature`, { ...d, signature: flipped(d.signature, bit) }] as const),
            ...Array.from({ length: 256 }, (_, i) => i).filter((i) => i !== algorithm).map((i) =>
                [`algorithm ${i}`, { ...d, key: other_key(i, d.key.key_data) }] as const),
        ];
        const outcome = (f: () => boolean): string => {
            try { return String(f()); } catch (e: unknown) { return `threw ${String(e)}`; }
        };
        const failures = others.filter(([, other]) => {
            computed.mockClear();
            const got = outcome(() => verify(v, other));
            const was_computed = computed.mock.calls.length === 1;
            return !was_computed || got !== outcome(() => other.key.verify(other.data, other.signature));
        });
        expect(failures.map(([what]) => what)).toEqual([]);
        expect(v.size).toBe(1);
    });

    // The same octets split otherwise between the key, the data and the
    // signature are another name.
    it('names the parts and where they end', () => {
        const octets = new Uint8Array(6);
        const names = Array.from({ length: 7 }, (_, i) => Array.from({ length: 7 - i }, (__, j) =>
            name_of_signature({ algorithm: 0, key_data: octets.slice(0, i) }, digest_of(octets.slice(i, i + j)), octets.slice(i + j)))).flat();
        expect(new Set(names).size).toBe(28);
        // A key that ends like a digest, with the signature that begins with one.
        const digest = digest_of(octets);
        const long = { algorithm: 0, key_data: Uint8Array.of(1, ...digest) };
        const short = { algorithm: 0, key_data: Uint8Array.of(1) };
        expect(name_of_signature(long, digest, new Uint8Array(0))).not.toBe(name_of_signature(short, digest, digest));
    });

    it('does not remember what fails, which has the same outcome again', () => {
        const good = signed(key_of(13), 'data');
        const cases: Array<readonly [string, SignedData, SigStatus, boolean]> = [
            ['broken signature', { ...good, signature: flipped(good.signature, 9) }, SigStatus.Invalid, false],
            ['short signature', { ...good, signature: good.signature.slice(1) }, SigStatus.Invalid, false],
            ['malformed key', { ...good, key: other_key(13, good.key.key_data.slice(1)) }, SigStatus.Invalid, true],
            ['unknown algorithm', { ...good, key: other_key(12, good.key.key_data) }, SigStatus.UnsupportedAlgorithm, true],
        ];
        for (const [what, d, status, throws] of cases) {
            const v = new VerifiedSignatures();
            for (let i = 0; i < 2; i++) {
                const got = verify_with_any([d.key], v.verify_with(d.data, d.signature));
                expect([what, got.status, got.error !== undefined, v.size]).toEqual([what, status, throws, 0]);
                if (status === SigStatus.UnsupportedAlgorithm) expect(got.error).toBeInstanceOf(DNSSecUnsupportedAlgorithmError);
            }
        }
    });

    // Of several keys with one tag the first gives the status and the error
    // when none verifies, and any may verify, remembered or not.
    it('tries several keys as without it', () => {
        const d = signed(key_of(13), 'data');
        const [malformed, other] = [other_key(13, Uint8Array.of(1)), key_of(13)];
        const v = new VerifiedSignatures();
        for (let i = 0; i < 2; i++) {
            expect(verify_with_any([malformed, other, d.key], v.verify_with(d.data, d.signature))).toEqual({ status: SigStatus.Verified });
            const without = verify_with_any([malformed, other], v.verify_with(d.data, d.signature));
            expect([without.status, without.error?.message]).toEqual([SigStatus.Invalid, expect.stringContaining('ECDSA key length')]);
        }
    });

    // Beyond the largest number a signature is computed each time, and those
    // remembered before stay.
    it('remembers no more than the largest number', () => {
        const key = key_of(15);
        const all = Array.from({ length: MAX_VERIFIED_SIGNATURES + 2 }, (_, i) => signed(key, String(i)));
        const v = new VerifiedSignatures();
        expect(all.every((d) => verify(v, d))).toBe(true);
        expect(v.size).toBe(MAX_VERIFIED_SIGNATURES);
        computed.mockClear();
        expect(all.every((d) => verify(v, d))).toBe(true);
        expect([v.size, computed.mock.calls.length]).toEqual([MAX_VERIFIED_SIGNATURES, 2]);
        const last = all[all.length - 1];
        expect(verify(v, { ...last, signature: flipped(last.signature, 0) })).toBe(false);
    });
});

describe('DNSSecZone with VerifiedSignatures', () => {
    const OWNER = 'www.example.';
    const APEX = 'example.';
    const at = (seconds: number) => (): Date => new Date(seconds * 1000);

    // signed_a is a zone of an A record, its RRSIG by key, valid from 1000 to
    // 2000, and the DNSKEY of key with the given flags and protocol.
    function signed_a(key: DNSKey, flags = 256, protocol = 3): { zone: DNSSecZone; sig: RRSig } {
        const registry = new Registry();
        register_dnssec_handlers_into(registry);
        const zone = new DNSSecZone();
        zone.set_registry(registry);
        zone.add_rr_from_parts(OWNER, 300, 'IN', 'A', '192.0.2.1');
        const unsigned = `A ${key.algorithm} 2 300 2000 1000 ${key.key_tag} ${APEX}`;
        const target = zone.create_digest_target(new RRSig(null, `${unsigned} AA==`), OWNER, TYPE_A);
        if (target === null) throw new Error('nothing to sign');
        const rr = zone.add_rr_from_parts(OWNER, 300, 'IN', 'RRSIG',
            `${unsigned} ${Buffer.from(key.sign(target)).toString('base64')}`);
        zone.add_rr_from_parts(APEX, 300, 'IN', 'DNSKEY',
            `${flags} ${protocol} ${key.algorithm} ${Buffer.from(key.key_data).toString('base64')}`);
        return { zone, sig: zone.handler(rr) as RRSig };
    }

    // A key without the Zone Key flag and with protocol 4 has the key tag of
    // the zone key with the same public key, so all that names a signature
    // is the same. Only the check of the flags tells them apart.
    it('checks the flags of the key each time', () => {
        const key = key_of(13);
        const { zone, sig } = signed_a(key);
        const v = new VerifiedSignatures();
        zone.set_verified_signatures(v);
        expect(zone.check_rrsig(OWNER, TYPE_A, sig).status).toBe(SigStatus.Verified);

        const { zone: other } = signed_a(key, 0, 4);
        other.set_verified_signatures(v);
        const [published] = other.find_dnskeys(APEX, key.key_tag, key.algorithm);
        const target = other.create_digest_target(sig, OWNER, TYPE_A);
        if (published === undefined || target === null) throw new Error('not the key tag of the zone key');
        computed.mockClear();
        expect(v.verify_with(target, sig.signature)(published)).toBe(true);
        expect(computed).not.toHaveBeenCalled(); // it is the signature remembered
        expect(other.check_rrsig(OWNER, TYPE_A, sig).status).toBe(SigStatus.NoMatchingKey);
    });

    it('makes the other checks each time', () => {
        const key = key_of(15);
        const { zone, sig } = signed_a(key);
        const v = new VerifiedSignatures();
        zone.set_verified_signatures(v);
        const status = (mode = KeyVerifyMode.None): SigStatus => zone.check_rrsig(OWNER, TYPE_A, sig, mode).status;
        const status_at = (seconds: number): SigStatus => { zone.set_clock(at(seconds)); return status(); };
        expect([1500, 2001, 999, 2000].map(status_at))
            .toEqual([SigStatus.Verified, SigStatus.Expired, SigStatus.NotYetValid, SigStatus.Verified]);
        expect(status(KeyVerifyMode.KSK)).toBe(SigStatus.NoMatchingKey);
        zone.add_trusted_key(zone.find_dnskeys(APEX)[0]);
        expect(status(KeyVerifyMode.KSK)).toBe(SigStatus.Verified);
        expect([v.size, computed.mock.calls.length]).toEqual([1, 1]);
        // Another record joins the RRset: other data.
        zone.add_rr_from_parts(OWNER, 300, 'IN', 'A', '192.0.2.2');
        expect(status()).toBe(SigStatus.Invalid);
    });

    it('computes every signature with none set', () => {
        const { zone, sig } = signed_a(key_of(15));
        for (const _ of [1, 2]) expect(zone.check_rrsig(OWNER, TYPE_A, sig).status).toBe(SigStatus.Verified);
        zone.set_verified_signatures(null);
        expect(zone.check_rrsig(OWNER, TYPE_A, sig).status).toBe(SigStatus.Verified);
        expect(computed).toHaveBeenCalledTimes(3);
    });
});
