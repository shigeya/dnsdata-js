// What a VerifiedSignatures remembers, and that nothing else is taken for it.
// Ports dnsdata-go `dnssec/verified_signatures_test.go`.

import * as crypto from 'crypto';
import { DNSSecUnsupportedAlgorithmError } from '../../src/dns_exception';
import { DNSKey, RRSig } from '../../src/dnssec/dnssec_rr';
import { DNSSecZone, KeyVerifyMode } from '../../src/dnssec/dnssec_zone';
import { register_dnssec_handlers_into } from '../../src/dnssec/handlers';
import { SigStatus, verify_with_any } from '../../src/dnssec/sigcheck';
import {
    MAX_VERIFIED_SIGNATURES, VerifiedSignatures, name_of_signature, verify_with,
} from '../../src/dnssec/verified_signatures';
import { StringToRRType } from '../../src/types/dns_type_table';
import { ResourceRecord } from '../../src/zone/dns_zone';
import { Registry } from '../../src/zone/registry';

const TYPE_A = StringToRRType('A');
const TYPE_DNSKEY = StringToRRType('DNSKEY');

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
const verify = (v: VerifiedSignatures, d: SignedData): boolean => verify_with(v, d.data, d.signature)(d.key);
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
        // The octets of the two are the same but for the length of the key.
        const other = digest_of(Uint8Array.of(1));
        const signature = Uint8Array.of(...other, 0, 0, 0, 1, 9);
        const longer = { algorithm: 0, key_data: Uint8Array.of(1, ...digest, 0, 0, 0, signature.length) };
        expect(name_of_signature(short, digest, signature)).not.toBe(name_of_signature(longer, other, Uint8Array.of(9)));
    });

    // The largest signature is that of an RSA key of 4096 bits, and the
    // largest key one whose exponent has 4096 bits too. For larger ones
    // nothing is looked up or remembered.
    it.each([[1027, 512, true], [1028, 512, false], [1027, 513, false]])(
        'uses a signature held with a key of %d octets and a signature of %d: %s', (key_octets, signature_octets, want) => {
            const d = { key: other_key(15, new Uint8Array(key_octets)), data: Uint8Array.of(1), signature: new Uint8Array(signature_octets) };
            const v = new VerifiedSignatures();
            expect(() => verify(v, d)).toThrow();
            v['names'].add(name_of_signature(d.key, digest_of(d.data), d.signature));
            if (want) expect(verify(v, d)).toBe(true);
            else expect(() => verify(v, d)).toThrow();
        });

    // Zeros before the exponent give another form of the same RSA key.
    it.each([[1027, 1, 1], [1028, 0, 2]])('with an RSA key of %d octets remembers %d', (octets, size, times) => {
        const d = signed(key_of(8), 'data');
        const exponent = d.key.key_data.slice(1, 1 + d.key.key_data[0]);
        const modulus = d.key.key_data.slice(1 + exponent.length);
        const exponent_octets = octets - 3 - modulus.length;
        const key = other_key(8, Uint8Array.of(0, exponent_octets >> 8, exponent_octets & 0xff,
            ...new Uint8Array(exponent_octets - exponent.length), ...exponent, ...modulus));
        const v = new VerifiedSignatures();
        expect([verify(v, { ...d, key }), verify(v, { ...d, key })]).toEqual([true, true]);
        expect([key.key_data.length, v.size, computed.mock.calls.length]).toEqual([octets, size, times]);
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
                const got = verify_with_any([d.key], verify_with(v, d.data, d.signature));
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
            expect(verify_with_any([malformed, other, d.key], verify_with(v, d.data, d.signature))).toEqual({ status: SigStatus.Verified });
            const without = verify_with_any([malformed, other], verify_with(v, d.data, d.signature));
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

    type MakeKey = (rr: ResourceRecord, value: string) => DNSKey;
    const plain: MakeKey = (rr, value) => new DNSKey(rr, value);

    // registry_of is a registry whose DNSKEYs make_key makes.
    function registry_of(make_key: MakeKey): Registry {
        const registry = new Registry();
        register_dnssec_handlers_into(registry);
        registry.register(TYPE_DNSKEY, make_key);
        return registry;
    }

    // signed_a is a zone of an A record at owner, its RRSIG by key, valid from
    // 1000 to 2000, and the DNSKEY of key with the given flags and protocol.
    function signed_a(key: DNSKey, flags = 256, protocol = 3, owner = OWNER): { zone: DNSSecZone; sig: RRSig } {
        const zone = new DNSSecZone();
        zone.set_registry(registry_of(plain));
        zone.add_rr_from_parts(owner, 300, 'IN', 'A', '192.0.2.1');
        const unsigned = `A ${key.algorithm} 2 300 2000 1000 ${key.key_tag} ${APEX}`;
        const target = zone.create_digest_target(new RRSig(null, `${unsigned} AA==`), owner, TYPE_A);
        if (target === null) throw new Error('nothing to sign');
        const rr = zone.add_rr_from_parts(owner, 300, 'IN', 'RRSIG',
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
        expect(verify_with(v, target, sig.signature)(published)).toBe(true);
        expect(computed).not.toHaveBeenCalled(); // it is the signature remembered
        expect(other.check_rrsig(OWNER, TYPE_A, sig).status).toBe(SigStatus.NoMatchingKey);
    });

    // A signature that verifies, by the key of a zone that does not have the
    // name, is rejected with the signature remembered too.
    it('checks the signer each time', () => {
        const owner = 'www.other.';
        const key = key_of(13);
        const { zone, sig } = signed_a(key, 256, 3, owner);
        const target = zone.create_digest_target(sig, owner, TYPE_A);
        if (target === null) throw new Error('nothing to verify');
        const v = new VerifiedSignatures();
        expect([verify_with(v, target, sig.signature)(key), v.size]).toEqual([true, 1]);
        zone.set_verified_signatures(v);
        expect(zone.check_rrsig(owner, TYPE_A, sig).status).toBe(SigStatus.Invalid);
    });

    // A registry can give keys with a computation of their own. It is made
    // each time, and what it finds is not remembered.
    describe('and keys with a computation of their own', () => {
        const signer = key_of(15);
        // Ways to make a key that accepts the signatures of another one.
        const keys_like = (accepts: DNSKey): Array<readonly [string, MakeKey]> => {
            const verify = (data: Uint8Array, signature: Uint8Array): boolean => accepts.verify(data, signature);
            const get_public_key = (): crypto.KeyObject => accepts.get_public_key();
            class WithVerify extends DNSKey {
                verify(data: Uint8Array, signature: Uint8Array): boolean { return accepts.verify(data, signature); }
            }
            class WithPublicKey extends DNSKey {
                get_public_key(): crypto.KeyObject { return accepts.get_public_key(); }
            }
            class WithPublicKeySet extends DNSKey {
                constructor(rr: ResourceRecord, value: string) {
                    super(rr, value);
                    this['_public_key'] = accepts.get_public_key();
                }
            }
            return [
                ['a verify', (rr, value) => new WithVerify(rr, value)],
                ['a get_public_key', (rr, value) => new WithPublicKey(rr, value)],
                ['the public key set', (rr, value) => new WithPublicKeySet(rr, value)],
                ['a verify on the key', (rr, value) => Object.assign(plain(rr, value), { verify })],
                ['a get_public_key on the key', (rr, value) => Object.assign(plain(rr, value), { get_public_key })],
            ];
        };

        // The published key is another one than the signer's: with a plain
        // key the signature does not verify.
        it.each(keys_like(signer))('%s: does not take what it accepts for a signature that verifies', (_, make_key) => {
            const published = key_of(15);
            const zone = new DNSSecZone();
            zone.add_rr_from_parts(OWNER, 300, 'IN', 'A', '192.0.2.1');
            zone.add_rr_from_parts(APEX, 300, 'IN', 'DNSKEY',
                `256 3 15 ${Buffer.from(published.key_data).toString('base64')}`);
            const unsigned = `A 15 2 300 2000 1000 ${published.key_tag} ${APEX}`;
            const target = zone.create_digest_target(new RRSig(null, `${unsigned} AA==`), OWNER, TYPE_A);
            if (target === null) throw new Error('nothing to sign');
            const sig = new RRSig(null, `${unsigned} ${Buffer.from(signer.sign(target)).toString('base64')}`);
            const v = new VerifiedSignatures();
            zone.set_verified_signatures(v);
            const status_with = (make: MakeKey): SigStatus => {
                zone.set_registry(registry_of(make));
                return zone.check_rrsig(OWNER, TYPE_A, sig).status;
            };
            expect([make_key, plain].map(status_with)).toEqual([SigStatus.Verified, SigStatus.Invalid]);
            expect(v.size).toBe(0);
        });

        it.each(keys_like(key_of(15)))('%s: is asked with the signature remembered', (_, make_key) => {
            const { zone, sig } = signed_a(signer);
            const v = new VerifiedSignatures();
            zone.set_verified_signatures(v);
            expect([zone.check_rrsig(OWNER, TYPE_A, sig).status, v.size]).toEqual([SigStatus.Verified, 1]);
            zone.set_registry(registry_of(make_key));
            expect(zone.check_rrsig(OWNER, TYPE_A, sig).status).toBe(SigStatus.Invalid);
        });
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
        const computed_with = (set: () => void): number => {
            set();
            computed.mockClear();
            for (const _ of [1, 2]) expect(zone.check_rrsig(OWNER, TYPE_A, sig).status).toBe(SigStatus.Verified);
            return computed.mock.calls.length;
        };
        expect(computed_with(() => undefined)).toBe(2);
        for (const none of [null, undefined as unknown as null]) {
            expect(computed_with(() => zone.set_verified_signatures(new VerifiedSignatures()))).toBe(1);
            expect(computed_with(() => zone.set_verified_signatures(none))).toBe(2);
        }
    });

    it('takes nothing else', () => {
        const { zone, sig } = signed_a(key_of(15));
        for (const other of [{}, { names: { has: () => true } }, new Set()]) {
            expect(() => zone.set_verified_signatures(other as unknown as VerifiedSignatures)).toThrow(TypeError);
        }
        expect([zone.check_rrsig(OWNER, TYPE_A, sig).status, computed.mock.calls.length]).toEqual([SigStatus.Verified, 1]);
    });
});
