// OPKEY RDATA (draft-shigeya-dns-opkey §2): built from a key's DER
// SubjectPublicKeyInfo and matched against it (§6.2). OPKEY is
// published as a TLSA RRset; its wire and presentation formats are those
// of TLSA (RFC 6698 §2.1, §2.2, `zone/rr/dane_rr.ts`). Mirrors dnsdata-go
// `zone/opkey.go` (`NewOPKEY`, `NewOPKEYForSPKI`, `OPKEY.Check`,
// `OPKEY.Usable`, `MatchOPKEYSPKI`).

import * as crypto from 'crypto';
import { DNSZoneRDataFormatError, OPKEYMatchError } from '../dns_exception';

// Field values that draft §2.1 permits in OPKEY RDATA (RFC 7218
// mnemonics DANE-EE, SPKI, SHA2-256, SHA2-512).
export const OPKEY_USAGE_DANE_EE = 3;
export const OPKEY_SELECTOR_SPKI = 1;
export const OPKEY_MATCHING_SHA256 = 1;
export const OPKEY_MATCHING_SHA512 = 2;

/** Digest algorithm (Node `crypto` name) and length per permitted matching type. */
const OPKEY_DIGESTS: ReadonlyMap<number, { readonly algorithm: string; readonly length: number }> = new Map([
    [OPKEY_MATCHING_SHA256, { algorithm: 'sha256', length: 32 }],
    [OPKEY_MATCHING_SHA512, { algorithm: 'sha512', length: 64 }],
]);

/** The permitted matching types, strongest first (draft §6.2: SHA-512 over SHA-256). */
const OPKEY_MATCHING_BY_STRENGTH: readonly number[] = [OPKEY_MATCHING_SHA512, OPKEY_MATCHING_SHA256];

/**
 * OPKEY RDATA: the TLSA fields read as OPKEY. Any TLSA RDATA can be held
 * here, including values the draft does not permit; readers filter with
 * {@link opkey_usable}, writers build with {@link new_opkey}.
 */
export interface OPKEY {
    readonly usage: number;
    readonly selector: number;
    readonly matching_type: number;
    readonly certificate_association_data: Uint8Array;
}

/**
 * Builds OPKEY RDATA for publication: usage DANE-EE (3), selector SPKI
 * (1) and `digest` (copied) as the certificate association data. Throws
 * DNSZoneRDataFormatError for a matching type other than SHA-256 (1) or
 * SHA-512 (2), or a digest of the wrong length for it (draft §2.1).
 */
export function new_opkey(matching_type: number, digest: Uint8Array): OPKEY {
    const k: OPKEY = {
        usage: OPKEY_USAGE_DANE_EE,
        selector: OPKEY_SELECTOR_SPKI,
        matching_type,
        certificate_association_data: Uint8Array.from(digest),
    };
    const err = opkey_check(k);
    if (err !== undefined) {
        throw err;
    }
    return k;
}

/**
 * Builds the OPKEY RDATA that publishes the key whose DER-encoded
 * SubjectPublicKeyInfo (RFC 5280) is `spki_der`, digested with
 * `matching_type` (SHA-256 or SHA-512). Throws DNSZoneRDataFormatError.
 */
export function new_opkey_for_spki(matching_type: number, spki_der: Uint8Array): OPKEY {
    if (spki_der.length === 0) {
        throw new DNSZoneRDataFormatError('OPKEY: empty SubjectPublicKeyInfo');
    }
    const digest = opkey_digest(matching_type, spki_der);
    if (digest === undefined) {
        throw new DNSZoneRDataFormatError(`OPKEY matching type ${matching_type} (want 1 or 2)`);
    }
    return new_opkey(matching_type, digest);
}

/**
 * Returns why `k` is not usable under draft §2.1, naming the first field
 * at fault, or undefined when it is: usage 3, selector 1, and matching
 * type 1 with 32 octets of data or matching type 2 with 64.
 */
export function opkey_check(k: OPKEY): DNSZoneRDataFormatError | undefined {
    if (k.usage !== OPKEY_USAGE_DANE_EE) {
        return new DNSZoneRDataFormatError(`OPKEY usage ${k.usage} (want 3)`);
    }
    if (k.selector !== OPKEY_SELECTOR_SPKI) {
        return new DNSZoneRDataFormatError(`OPKEY selector ${k.selector} (want 1)`);
    }
    const spec = OPKEY_DIGESTS.get(k.matching_type);
    if (spec === undefined) {
        return new DNSZoneRDataFormatError(`OPKEY matching type ${k.matching_type} (want 1 or 2)`);
    }
    const got = k.certificate_association_data.length;
    if (got !== spec.length) {
        return new DNSZoneRDataFormatError(
            `OPKEY matching type ${k.matching_type} with ${got} octets of data (want ${spec.length})`);
    }
    return undefined;
}

/**
 * Whether a verifier may use `k` (draft §2.1). An RR that is not usable
 * is ignored (RFC 7671); {@link opkey_check} gives the reason.
 */
export function opkey_usable(k: OPKEY): boolean {
    return opkey_check(k) === undefined;
}

/**
 * Whether the key whose DER-encoded SubjectPublicKeyInfo is `spki_der`
 * is listed in `keys`, by the procedure of draft §6.2:
 *
 *  1. records that are not usable ({@link opkey_usable}) are discarded;
 *  2. among the matching types in `supported` that a usable record
 *     carries, the strongest is selected (SHA-512 over SHA-256);
 *  3. the key matches if and only if a usable record of the selected
 *     matching type carries the digest of `spki_der`.
 *
 * `supported` defaults to both SHA-256 and SHA-512. No usable record of
 * a supported matching type means no match, not an error. The records
 * must come from an answer the caller has validated; the DNSSEC status
 * is not checked here (draft §6.1).
 *
 * Throws OPKEYMatchError for an empty `spki_der` or a value in
 * `supported` other than 1 or 2.
 */
export function match_opkey_spki(
    spki_der: Uint8Array,
    keys: readonly OPKEY[],
    supported: readonly number[] = OPKEY_MATCHING_BY_STRENGTH,
): boolean {
    if (spki_der.length === 0) {
        throw new OPKEYMatchError('empty SubjectPublicKeyInfo');
    }
    const wanted = supported.length === 0 ? OPKEY_MATCHING_BY_STRENGTH : supported;
    const unknown = wanted.find((mt) => !OPKEY_DIGESTS.has(mt));
    if (unknown !== undefined) {
        throw new OPKEYMatchError(`unsupported matching type ${unknown} (want 1 or 2)`);
    }
    const usable = keys.filter(opkey_usable);
    const selected = OPKEY_MATCHING_BY_STRENGTH.find(
        (mt) => wanted.includes(mt) && usable.some((k) => k.matching_type === mt));
    if (selected === undefined) {
        return false;
    }
    const digest = opkey_digest(selected, spki_der) as Uint8Array;
    return usable.some((k) => k.matching_type === selected && bytes_equal(k.certificate_association_data, digest));
}

/** Digests `data` with a permitted matching type; undefined for any other. */
function opkey_digest(matching_type: number, data: Uint8Array): Uint8Array | undefined {
    const spec = OPKEY_DIGESTS.get(matching_type);
    if (spec === undefined) {
        return undefined;
    }
    return Uint8Array.from(crypto.createHash(spec.algorithm).update(data).digest());
}

function bytes_equal(a: Uint8Array, b: Uint8Array): boolean {
    return a.length === b.length && a.every((v, i) => v === b[i]);
}
