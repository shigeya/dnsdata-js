// OPKEY RDATA built and matched by SubjectPublicKeyInfo
// (draft-shigeya-dns-opkey §2.1, §6.2). Mirrors dnsdata-go
// zone/opkey.go for the constructors and the matching procedure;
// the shared vectors are in records_01.spec.ts.

import * as crypto from 'crypto';
import { DNSZoneRDataFormatError, OPKEYMatchError } from '../../src/dns_exception';
import {
    OPKEY,
    OPKEY_MATCHING_SHA256,
    OPKEY_MATCHING_SHA512,
    OPKEY_SELECTOR_SPKI,
    OPKEY_USAGE_DANE_EE,
    match_opkey_spki,
    new_opkey,
    new_opkey_for_spki,
    opkey_check,
    opkey_usable,
} from '../../src/zone/opkey';

const SPKI = Uint8Array.from([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 1, 2, 3]);
const OTHER_SPKI = Uint8Array.from([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 9, 9, 9]);

function digest(algorithm: string, data: Uint8Array): Uint8Array {
    return Uint8Array.from(crypto.createHash(algorithm).update(data).digest());
}

function record(matching_type: number, data: Uint8Array, usage = 3, selector = 1): OPKEY {
    return { usage, selector, matching_type, certificate_association_data: data };
}

describe('new_opkey', () => {
    it('builds DANE-EE / SPKI RDATA and copies the digest', () => {
        const d = digest('sha256', SPKI);
        const k = new_opkey(OPKEY_MATCHING_SHA256, d);
        expect(k.usage).toBe(OPKEY_USAGE_DANE_EE);
        expect(k.selector).toBe(OPKEY_SELECTOR_SPKI);
        expect(k.matching_type).toBe(OPKEY_MATCHING_SHA256);
        expect(k.certificate_association_data).toEqual(d);
        d[0] ^= 0xff;
        expect(k.certificate_association_data).not.toEqual(d);
    });

    it.each([
        ['unknown matching type', 0, 32],
        ['SHA-256 with 64 octets', OPKEY_MATCHING_SHA256, 64],
        ['SHA-512 with 32 octets', OPKEY_MATCHING_SHA512, 32],
    ])('rejects %s', (_name, mt, length) => {
        expect(() => new_opkey(mt, new Uint8Array(length))).toThrow(DNSZoneRDataFormatError);
    });
});

describe('new_opkey_for_spki', () => {
    it.each([
        [OPKEY_MATCHING_SHA256, 'sha256'],
        [OPKEY_MATCHING_SHA512, 'sha512'],
    ])('digests the SPKI with matching type %d', (mt, algorithm) => {
        expect(new_opkey_for_spki(mt, SPKI).certificate_association_data).toEqual(digest(algorithm, SPKI));
    });

    it('rejects an empty SPKI', () => {
        expect(() => new_opkey_for_spki(OPKEY_MATCHING_SHA256, new Uint8Array(0))).toThrow(DNSZoneRDataFormatError);
    });

    it('rejects an unknown matching type', () => {
        expect(() => new_opkey_for_spki(3, SPKI)).toThrow(DNSZoneRDataFormatError);
    });
});

describe('opkey_check / opkey_usable', () => {
    it.each([
        ['usage', record(1, new Uint8Array(32), 2), /usage 2/],
        ['selector', record(1, new Uint8Array(32), 3, 0), /selector 0/],
        ['matching type', record(0, new Uint8Array(32)), /matching type 0/],
        ['data length', record(2, new Uint8Array(32)), /32 octets/],
        ['data length for SHA-256', record(1, new Uint8Array(64)), /64 octets/],
    ])('names the first field at fault: %s', (_name, k, message) => {
        const err = opkey_check(k);
        expect(err).toBeInstanceOf(DNSZoneRDataFormatError);
        expect(err?.message).toMatch(message);
        expect(opkey_usable(k)).toBe(false);
    });

    it('accepts a permitted record', () => {
        const k = record(2, new Uint8Array(64));
        expect(opkey_check(k)).toBeUndefined();
        expect(opkey_usable(k)).toBe(true);
    });
});

describe('match_opkey_spki', () => {
    const sha256 = record(OPKEY_MATCHING_SHA256, digest('sha256', SPKI));
    const sha512 = record(OPKEY_MATCHING_SHA512, digest('sha512', SPKI));
    const other512 = record(OPKEY_MATCHING_SHA512, digest('sha512', OTHER_SPKI));

    it('matches a listed key with both matching types supported by default', () => {
        expect(match_opkey_spki(SPKI, [sha256])).toBe(true);
        expect(match_opkey_spki(SPKI, [sha512])).toBe(true);
        expect(match_opkey_spki(OTHER_SPKI, [sha256, sha512])).toBe(false);
    });

    it('selects SHA-512 over SHA-256 when both are present', () => {
        expect(match_opkey_spki(SPKI, [sha256, other512])).toBe(false);
        expect(match_opkey_spki(SPKI, [sha256, other512], [OPKEY_MATCHING_SHA256])).toBe(true);
    });

    it('ignores records that are not usable', () => {
        const bad_usage = { ...sha512, usage: 2 };
        expect(match_opkey_spki(SPKI, [bad_usage, sha256])).toBe(true);
        expect(match_opkey_spki(SPKI, [bad_usage])).toBe(false);
        const short_sha512 = record(OPKEY_MATCHING_SHA512, new Uint8Array(32));
        expect(match_opkey_spki(SPKI, [short_sha512, sha256])).toBe(true);
    });

    it('treats an empty supported list as both matching types', () => {
        expect(match_opkey_spki(SPKI, [sha256], [])).toBe(true);
        expect(match_opkey_spki(SPKI, [sha256, other512], [])).toBe(false);
    });

    it('does not match with no usable record of a supported type', () => {
        expect(match_opkey_spki(SPKI, [])).toBe(false);
        expect(match_opkey_spki(SPKI, [sha512], [OPKEY_MATCHING_SHA256])).toBe(false);
    });

    it('rejects an empty SPKI', () => {
        expect(() => match_opkey_spki(new Uint8Array(0), [sha256])).toThrow(OPKEYMatchError);
    });

    it('rejects an unsupported matching type', () => {
        expect(() => match_opkey_spki(SPKI, [sha256], [1, 3])).toThrow(OPKEYMatchError);
    });

    it('does not modify its arguments', () => {
        const keys = [sha256, other512];
        const supported = [OPKEY_MATCHING_SHA256];
        match_opkey_spki(SPKI, keys, supported);
        expect(keys).toEqual([sha256, other512]);
        expect(supported).toEqual([OPKEY_MATCHING_SHA256]);
    });
});
