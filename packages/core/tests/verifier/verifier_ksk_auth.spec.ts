// KSK authentication tests for the chain walker.
//
// A zone's DNSKEY rrset counts as authenticated only when an RRSIG over
// it verifies with a DNSKEY that is itself authenticated: its DS digest
// matches the validated parent DS rrset, or (at the root) it matches a
// configured trust anchor. These tests inject keys into the DNSKEY
// rrset, tamper with the KSK signature, drop the SEP flag from a real
// KSK, and collide key tags, at both a child zone and the root.

import * as crypto from 'crypto';

import { DNSSecZone, KeyVerifyMode } from '../../src/dnssec/dnssec_zone';
import { DNSKey } from '../../src/dnssec/dnssec_rr';
import { SigStatus } from '../../src/dnssec/sigcheck';
import { ReasonCode, Verdict } from '../../src/verifier';
import {
    ALGO_ED25519, ATTACKER_ADDR, CHILD, CHILD_ADDR, DNSKEY_PROTOCOL, FLAGS_KSK, FLAGS_ZSK, TTL, TYPE_DNSKEY,
    ZoneSetup, add_rsa_key, add_signed, delegate, inject_key, legit_child, make_zone, sign_with, validate_child,
} from './key_auth_fixtures';

const MAX_COLLISION_TRIES = 20000;

describe('Verifier KSK authentication: baseline', () => {
    it('validates an untouched chain as Secure', async () => {
        const root = make_zone('.');
        const child = legit_child(root);
        const result = await validate_child(root, root.ksk, child);
        expect(result.verdict).toBe(Verdict.Secure);
    });
});

describe('Verifier KSK authentication: tampered KSK signature', () => {
    it('returns Bogus when the child KSK RRSIG over DNSKEY has tampered octets', async () => {
        const root = make_zone('.');
        const child = legit_child(root, { tamperDnskeySig: true });
        const result = await validate_child(root, root.ksk, child);
        expect(result.verdict).toBe(Verdict.Bogus);
        expect(result.bogusAt).toBe(CHILD);
    });

    it('returns Bogus when the root KSK RRSIG over DNSKEY has tampered octets', async () => {
        const root = make_zone('.', { tamperDnskeySig: true });
        const child = legit_child(root);
        const result = await validate_child(root, root.ksk, child);
        expect(result.verdict).toBe(Verdict.Bogus);
        expect(result.bogusAt).toBe('.');
    });
});

describe.each([
    ['SEP-flagged', FLAGS_KSK],
    ['non-SEP', FLAGS_ZSK],
])('Verifier KSK authentication: injected %s key', (_name, flags) => {
    it('returns Bogus when the injected key signs the child DNSKEY rrset and the data', async () => {
        const root = make_zone('.');
        const child = make_zone(CHILD);
        delegate(root, CHILD, child.ksk);
        const attacker = inject_key(child, flags);
        add_signed(child.zone, CHILD, ATTACKER_ADDR, attacker.ksk);

        const result = await validate_child(root, root.ksk, child);
        expect(result.verdict).toBe(Verdict.Bogus);
        expect(result.bogusAt).toBe(CHILD);
        expect(result.answer).toBeUndefined();
    });

    it('returns Bogus when the injected key signs the root DNSKEY rrset and a forged DS', async () => {
        const root = make_zone('.');
        const attacker = inject_key(root, flags);
        const child = make_zone(CHILD);
        add_signed(child.zone, CHILD, ATTACKER_ADDR, child.ksk);
        delegate(attacker, CHILD, child.ksk);

        const result = await validate_child(root, root.ksk, child);
        expect(result.verdict).toBe(Verdict.Bogus);
        expect(result.bogusAt).toBe('.');
        expect(result.answer).toBeUndefined();
    });
});

describe('Verifier KSK authentication: KSK without the SEP flag', () => {
    it('validates a child whose DS-matched KSK lacks the SEP flag as Secure', async () => {
        const root = make_zone('.');
        const child = legit_child(root, { kskFlags: FLAGS_ZSK });
        const result = await validate_child(root, root.ksk, child);
        expect(result.verdict).toBe(Verdict.Secure);
    });

    it('validates a root whose anchor-matched KSK lacks the SEP flag as Secure', async () => {
        const root = make_zone('.', { kskFlags: FLAGS_ZSK });
        const child = legit_child(root);
        const result = await validate_child(root, root.ksk, child);
        expect(result.verdict).toBe(Verdict.Secure);
    });
});

//////////////////////////////////////////////////////////// not a zone key

// A DNSKEY verifies RRSIGs only with its Zone Key flag set, protocol 3 (RFC
// 4034 §2.1.1, §2.1.2; RFC 4035 §5.3.1), and its REVOKE flag not set (RFC
// 5011 §2.1). Ports dnsdata-go
// `verifier/zonekey_test.go` and `dnssec/zonekey_test.go`.
describe.each([
    ['no flag', 0, DNSKEY_PROTOCOL],
    ['SEP without zone key', 1, DNSKEY_PROTOCOL],
    ['protocol 2', FLAGS_KSK, 2],
    ['protocol 0', FLAGS_ZSK, 0],
    ['revoked KSK', 0x0181, DNSKEY_PROTOCOL],
    ['revoked ZSK', 0x0180, DNSKEY_PROTOCOL],
])('a key that is not a zone key: %s', (_name, flags, protocol) => {
    const form = { kskFlags: flags, kskProtocol: protocol };

    it.each(['.', CHILD])('is Bogus when it is the only key of %s, though the DS or anchor matches', async (at) => {
        const root = make_zone('.', at === '.' ? form : {});
        const child = legit_child(root, at === CHILD ? form : {});
        const result = await validate_child(root, root.ksk, child);
        expect(result.verdict).toBe(Verdict.Bogus);
        expect(result.bogusAt).toBe(at);
        expect(result.reasonCode).toBe(ReasonCode.NoMatchingKey);
    });

    it('signs no data as a second key, and leaves the data of the first alone', async () => {
        const { root, child, second } = second_key_chain(flags, protocol);
        expect((await validate_child(root, root.ksk, child)).verdict).toBe(Verdict.Secure);

        const forged = second_key_chain(flags, protocol, true);
        const result = await validate_child(forged.root, forged.root.ksk, forged.child);
        expect(result.verdict).toBe(Verdict.Bogus);
        expect(result.reasonCode).toBe(ReasonCode.NoMatchingKey);
        expect(second.protocol).toBe(protocol);
    });

    it('verifies nothing in any mode, even when trusted', () => {
        const { zone, ksk } = make_zone(CHILD, form);
        zone.add_trusted_key(ksk);
        for (const mode of [KeyVerifyMode.None, KeyVerifyMode.KSK, KeyVerifyMode.ZSK, KeyVerifyMode.CSK]) {
            const statuses = zone.check_rrset(CHILD, TYPE_DNSKEY, mode).map((r) => r.status);
            expect(statuses).toEqual([SigStatus.NoMatchingKey]);
        }
    });
});

it('a second key that is a zone key signs data', async () => {
    const { root, child } = second_key_chain(FLAGS_ZSK, DNSKEY_PROTOCOL, true);
    expect((await validate_child(root, root.ksk, child)).verdict).toBe(Verdict.Secure);
});

// second_key_chain is a root and child whose DNSKEY rrset, signed by the
// KSK, holds a second key; the A record is signed by the KSK, or by the
// second key alone.
function second_key_chain(flags: number, protocol: number, signedBySecond = false):
    { root: ZoneSetup; child: ZoneSetup; second: DNSKey } {
    const root = make_zone('.');
    const child = make_zone(CHILD);
    const second = add_rsa_key(child.zone, CHILD, flags, protocol);
    sign_with(child.zone, CHILD, TYPE_DNSKEY, child.ksk);
    add_signed(child.zone, CHILD, CHILD_ADDR, signedBySecond ? second : child.ksk);
    delegate(root, CHILD, child.ksk);
    return { root, child, second };
}

//////////////////////////////////////////////////////////// key-tag collision

interface Ed25519Key {
    raw: Buffer;
    privateKey: crypto.KeyObject;
}

function ed25519_key(): Ed25519Key {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const jwk = publicKey.export({ format: 'jwk' }) as { x: string };
    return { raw: Buffer.from(jwk.x, 'base64url'), privateKey };
}

function tag_of(flags: number, raw: Buffer): number {
    return new DNSKey(null, flags, DNSKEY_PROTOCOL, ALGO_ED25519, new Uint8Array(raw)).key_tag;
}

// colliding_ed25519_keys returns a KSK (flags 257) and a ZSK (flags
// 256) whose key tags are equal.
function colliding_ed25519_keys(): { ksk: Ed25519Key; zsk: Ed25519Key } {
    const kskByTag = new Map<number, Ed25519Key>();
    const zskByTag = new Map<number, Ed25519Key>();
    for (let i = 0; i < MAX_COLLISION_TRIES; i++) {
        const k = ed25519_key();
        const asKsk = tag_of(FLAGS_KSK, k.raw);
        const asZsk = tag_of(FLAGS_ZSK, k.raw);
        const zsk = zskByTag.get(asKsk);
        if (zsk) return { ksk: k, zsk };
        const ksk = kskByTag.get(asZsk);
        if (ksk) return { ksk, zsk: k };
        kskByTag.set(asKsk, k);
        zskByTag.set(asZsk, k);
    }
    throw new Error('no key-tag collision found');
}

function add_ed25519_key(zone: DNSSecZone, apex: string, flags: number, k: Ed25519Key): DNSKey {
    const rr = zone.add_rr_from_parts(apex, TTL, 'IN', 'DNSKEY',
        `${flags} ${DNSKEY_PROTOCOL} ${ALGO_ED25519} ${k.raw.toString('base64')}`);
    const key = rr.get_handler() as DNSKey;
    key.set_private_key(k.privateKey);
    return key;
}

describe('Verifier KSK authentication: key-tag collision', () => {
    it('validates a zone whose KSK shares its key tag with a ZSK listed first', async () => {
        const { ksk: kskPair, zsk: zskPair } = colliding_ed25519_keys();
        const root = make_zone('.');
        const zone = new DNSSecZone();
        zone.add_rr_from_parts(CHILD, TTL, 'IN', 'SOA', 'ns1.example. admin.example. 2021010101 3600 900 604800 86400');
        const zsk = add_ed25519_key(zone, CHILD, FLAGS_ZSK, zskPair);
        const ksk = add_ed25519_key(zone, CHILD, FLAGS_KSK, kskPair);
        expect(zsk.key_tag).toBe(ksk.key_tag);
        sign_with(zone, CHILD, TYPE_DNSKEY, ksk);
        add_signed(zone, CHILD, CHILD_ADDR, ksk);
        delegate(root, CHILD, ksk);

        const result = await validate_child(root, root.ksk, { apex: CHILD, zone, ksk });
        expect(result.verdict).toBe(Verdict.Secure);
    });
});
