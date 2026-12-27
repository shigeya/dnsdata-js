// Signatures that verified, remembered across validations.
//
// Ports dnsdata-go `dnssec/verified_signatures.go`.

import * as crypto from 'crypto';
import type { DNSKey } from './dnskey';

// The largest number of signatures a VerifiedSignatures remembers.
// Validating some hundred names takes a few hundred. Each chain is walked
// from the root, so the signatures of the root and the top-level domains,
// which most names share, are among the first.
export const MAX_VERIFIED_SIGNATURES = 4096;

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
// remembered. Nor is one beyond the first 4,096: it is checked again each
// time.
//
// Any number of validate() calls in progress can use one. It cannot be
// shared between worker threads.
export class VerifiedSignatures {
    private readonly names = new Set<string>();

    // The number of signatures remembered.
    get size(): number {
        return this.names.size;
    }

    // verify_with returns what gives the outcome of DNSKey.verify for
    // signature over data under a key, without computing it when it is
    // held that it verifies. For DNSSecZone.
    verify_with(data: Uint8Array, signature: Uint8Array): (key: DNSKey) => boolean {
        const digest = sha256([data]); // once: any number of keys can have one tag
        return (key) => {
            const name = name_of_signature(key, digest, signature);
            if (this.names.has(name)) return true;
            const verified = key.verify(data, signature);
            if (verified && this.names.size < MAX_VERIFIED_SIGNATURES) this.names.add(name);
            return verified;
        };
    }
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
