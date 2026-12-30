// The spelling of a name that is hashed, an RRset of two classes, and the
// sizes of a key and a signature that are checked.
// Ports dnsdata-go `dnssec/name_class_test.go`.

import * as crypto from 'crypto';

import { DNSKey, DNSRR_NSEC3, RRSig } from '../../src/dnssec/dnssec_rr';
import { DNSSecZone, KeyVerifyMode } from '../../src/dnssec/dnssec_zone';
import { SigStatus } from '../../src/dnssec/sigcheck';
import * as signer from '../../src/dnssec/signer';
import { registerAllHandlers } from '../../src/index';
import { StringToRRType } from '../../src/types/dns_type_table';

const TYPE_A = StringToRRType('A');
const TTL = 300;
const INCEPTION = Date.UTC(2026, 0, 1) / 1000;
const EXPIRE = Date.UTC(2036, 0, 1) / 1000;
const ALG_RSASHA256 = 8;
const ALG_ECDSAP256SHA256 = 13;
const DATA = new TextEncoder().encode('data');

beforeAll(() => registerAllHandlers());

// An NSEC3 hash is over the canonical form of the name (RFC 5155 §5): the
// case of its letters, an escape and the final dot do not change it.
describe('DNSRR_NSEC3.compute_hash', () => {
    const hash = (name: string): string =>
        Buffer.from(DNSRR_NSEC3.compute_hash(name, 1, 12, new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd]))).toString('hex');

    it.each(['NS1.EXAMPLE.', 'Ns1.eXample.', 'ns1.example', '\\110s1.example.', '\\078s1.example.'])(
        'is that of ns1.example. for %s', (name) => expect(hash(name)).toBe(hash('ns1.example.')));

    it('is another for another name', () => expect(hash('ns1x.example.')).not.toBe(hash('ns1.example.')));
});

// Records of two classes at one name are not one RRset (RFC 2181 §5): there
// is nothing to sign, and no signature covers them.
it('does not take records of two classes for an RRset', () => {
    const owner = 'www.example.';
    const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const key = signer.new_key('example.', signer.FlagsKSK, ALG_ECDSAP256SHA256, privateKey);
    const zone = new DNSSecZone();
    zone.add_rr(key.dnskey_record(TTL));
    zone.add_rr_from_parts(owner, TTL, 'IN', 'A', '192.0.2.1');
    const rr = zone.sign_rr(owner, TTL, TYPE_A, key.signing_key(), INCEPTION, EXPIRE);
    if (rr === null) throw new Error('nothing to sign');
    const sig = zone.handler(rr) as RRSig;
    expect(zone.check_rrsig(owner, TYPE_A, sig, KeyVerifyMode.None).status).toBe(SigStatus.Verified);

    zone.add_rr_from_parts(owner, TTL, 'CHAOS', 'A', '192.0.2.2');

    expect(zone.check_rrsig(owner, TYPE_A, sig, KeyVerifyMode.None)).toEqual({ rrsig: sig, status: SigStatus.Invalid });
    expect(zone.sign_rr(owner, TTL, TYPE_A, key.signing_key(), INCEPTION, EXPIRE)).toBeNull();
});

// An RRSIG is over an RRset of its own class (RFC 4035 §5.3.1).
it.each([['IN', 1], ['CHAOS', 0]])('find_rrsigs with an RRSIG of class %s over an RRset of class IN: %d', (rrclass, want) => {
    const owner = 'www.example.';
    const zone = new DNSSecZone();
    zone.add_rr_from_parts(owner, TTL, 'IN', 'A', '192.0.2.1');
    zone.add_rr_from_parts(owner, TTL, rrclass, 'RRSIG', `A 13 2 ${TTL} ${EXPIRE} ${INCEPTION} 1 example. AAAA`);
    expect(zone.find_rrsigs(owner, TYPE_A)).toHaveLength(want);
});

// A key above 4096 bits is not used, whether the signature is right or not.
it.each([[4096, true], [4104, false]])('DNSKey.verify with an RSA key of %d bits: %s', (bits, want) => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: bits });
    const jwk = publicKey.export({ format: 'jwk' });
    const exponent = Buffer.from(jwk.e ?? '', 'base64url');
    const modulus = Buffer.from(jwk.n ?? '', 'base64url');
    // RFC 3110 §2; a leading zero octet does not make the modulus larger.
    for (const n of [modulus, Buffer.concat([Buffer.alloc(1), modulus])]) {
        const key = new DNSKey(null, 256, 3, ALG_RSASHA256, new Uint8Array(Buffer.concat([Buffer.from([exponent.length]), exponent, n])));
        key.set_private_key(privateKey);
        expect(key.verify(DATA, key.sign(DATA))).toBe(want);
    }
});

// r || s has one length. A longer signature is not taken apart: the time it
// takes would grow with it.
it('DNSKey.verify with an ECDSA signature of another length', () => {
    const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const key = signer.new_key('example.', signer.FlagsKSK, ALG_ECDSAP256SHA256, privateKey).signing_key();
    const signature = key.sign(DATA);
    expect(key.verify(DATA, signature)).toBe(true);
    expect(key.verify(DATA, signature.subarray(1))).toBe(false);
    expect(key.verify(DATA, new Uint8Array([...signature, 0]))).toBe(false);
    expect(key.verify(DATA, new Uint8Array(60000))).toBe(false);
});
