// Signatures that verified, remembered across validations.
//
// Ports dnsdata-go `dnssec/verified_signatures.go`.

import * as crypto from 'crypto';
import { DNSKey } from './dnskey';

// The largest number of signatures a VerifiedSignatures remembers.
// Validating some hundred names takes a few hundred. Each chain is walked
// from the root, so the signatures of the root and the top-level domains,
// which most names share, are among the first.
export const MAX_VERIFIED_SIGNATURES = 4096;

// The most octets of a signature and of a public key that a
// VerifiedSignatures is used with. No DNSSEC algorithm has larger ones: an RSA
// signature is as long as the modulus, and an RSA key is the length of the
// exponent, in up to 3 octets, the exponent and the modulus, each of up to
// 4096 bits (RFC 3110 §2). Larger ones are not hashed: a server can put one
// beside thousands of keys or signatures that take no time to reject.
const MAX_RSA_OCTETS = 4096 / 8;
export const MAX_REMEMBERED_SIGNATURE_OCTETS = MAX_RSA_OCTETS;
export const MAX_REMEMBERED_KEY_OCTETS = 3 + 2 * MAX_RSA_OCTETS;

// VerifiedSignatures remembers signatures that verified, so that a set of
// validations that see the same ones, such as those of the root zone, make
// the public-key computation for each once. Create one for the set, give it
// to each verifier (VerifierOptions.verifiedSignatures) or zone
// (DNSSecZone.set_verified_signatures), and drop it with the set.
//
// What it holds is that a signature is one over some data by a key: the
// algorithm, the whole public key, all of the signed data (RFC 4034
// §3.1.8.1) and the whole signature, as DNSKey.verify gets them. That does
// not depend on the time, the zone or the trust anchors. Everything else
// that decides whether an RRSIG verifies is checked each time: its validity
// window, its signer, and the flags, the key tag and the authentication of
// the key. Zones and verifiers of any kind can therefore share one, and no
// outcome differs from that without it.
//
// A signature that did not verify, or could not be checked, is not
// remembered. Nor is one beyond the first 4,096, which a single zone with many
// signatures can fill, or one of more than 512 octets or by a key of more than
// 1,027, the most that DNSSEC allows. Each of these is checked again each
// time, with the same outcome. So is every signature under a key of a class
// derived from DNSKey, which a registry can give: what its computation finds
// holds for the zones that use the class only.
//
// Any number of validate() calls in progress can use one. It cannot be
// shared between worker threads.
export class VerifiedSignatures {
    private readonly names = new Set<string>();

    // The number of signatures remembered.
    get size(): number {
        return this.names.size;
    }
}

// verify_with returns what gives the outcome of DNSKey.verify for signature
// over data under a key, without computing it when verified holds that it
// verifies. A null verified holds nothing. For DNSSecZone; it is no method, so
// that the package gives its callers no way to add to a VerifiedSignatures.
export function verify_with(verified: VerifiedSignatures | null, data: Uint8Array,
                            signature: Uint8Array): (key: DNSKey) => boolean {
    const compute = (key: DNSKey): boolean => key.verify(data, signature);
    if (verified === null || signature.length > MAX_REMEMBERED_SIGNATURE_OCTETS) return compute;
    const names = verified['names'];
    // Once, as any number of keys can have one tag, and only for a key that
    // needs it.
    let digest: Buffer | undefined;
    return (key) => {
        if (key.key_data.length > MAX_REMEMBERED_KEY_OCTETS || !computes_as_dnskey(key)) return compute(key);
        digest ??= sha256([data]);
        const name = name_of_signature(key, digest, signature);
        if (names.has(name)) return true;
        const is_verified = compute(key);
        if (is_verified && names.size < MAX_VERIFIED_SIGNATURES) names.add(name);
        return is_verified;
    };
}

// computes_as_dnskey reports whether key.verify is the computation of DNSKey
// with key.key_data, which a derived class can replace in more ways than by
// its methods.
function computes_as_dnskey(key: DNSKey): boolean {
    return Object.getPrototypeOf(key) === DNSKey.prototype
        && key.verify === DNSKey.prototype.verify && key.get_public_key === DNSKey.prototype.get_public_key;
}

const sha256 = (parts: readonly Uint8Array[]): Buffer =>
    parts.reduce((hash, part) => hash.update(part), crypto.createHash('sha256')).digest();

function length_of(octets: Uint8Array): Buffer {
    const length = Buffer.alloc(4);
    length.writeUInt32BE(octets.length);
    return length;
}

// name_of_signature names signature under key over the data with that SHA-256
// digest. Each part has a fixed size or its length before it, so that no
// other parts give the same octets. Exported for tests.
export function name_of_signature(key: { readonly algorithm: number; readonly key_data: Uint8Array },
                                  digest: Uint8Array, signature: Uint8Array): string {
    return sha256([
        Uint8Array.of(key.algorithm), length_of(key.key_data), key.key_data, digest, length_of(signature), signature,
    ]).toString('hex');
}
