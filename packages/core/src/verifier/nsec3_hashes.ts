// The NSEC3 hashes of one validate() call, and the NSEC3s of a zone that
// names are tested against with them.
// Ports dnsdata-go `verifier/nsec3_hashes.go`.

import { DNSRR_NSEC3 } from '../dnssec/dnssec_rr';
import type { DNSSecZone } from '../dnssec/dnssec_zone';
import { type Nsec3Candidate, nsec3_candidates } from './negative';

// The largest number of NSEC3 hashes computed during one validate() call.
// Names are hashed before a signature is checked, with the parameters of
// every NSEC3 received, so the responses must not choose the number freely.
//
// The answers of signed zones stay below it. The NSEC3s of a zone share one
// set of parameters, and a name is hashed for the zone it is in, so the
// names are the query name, its ancestors up to the root and a wildcard, at
// most 129 for the 127 labels a name can have, at each of the
// 1 + MAX_ALIAS_HOPS names of an alias chain: 1,419 hashes in all, and twice
// as many while a zone replaces its parameters and has both sets.
const MAX_NSEC3_HASHES = 3000;

// The only NSEC3 hash algorithm defined, SHA-1 (RFC 5155 §11).
export const NSEC3_HASH_SHA1 = 1;

// Nsec3Params are the parameters of an NSEC3 hash (RFC 5155 §5); key tells
// one set from another.
interface Nsec3Params {
    readonly key:        string;
    readonly iterations: number;
    readonly salt:       Uint8Array;
}

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

// Nsec3Hashes computes the NSEC3 hashes of one validate() call, each once,
// up to MAX_NSEC3_HASHES. Past that it is exhausted and gives no hash, not
// even one computed before: no NSEC3 is then used in a proof, as if the
// responses had none.
export class Nsec3Hashes {
    private readonly computed = new Map<string, Uint8Array | null>(); // null for a name that has no hash
    private readonly sets = new Map<DNSSecZone, Nsec3Set>(); // of the answer at hand
    private out_of_hashes = false;

    get exhausted(): boolean {
        return this.out_of_hashes;
    }

    // nsec3s_of returns the NSEC3s of z, an answer of the zone named
    // zone_name, that can take part in a proof (nsec3_candidates), or none
    // once the hashes are exhausted.
    nsec3s_of(z: DNSSecZone, zone_name: string): Nsec3Set {
        const seen = this.sets.get(z);
        if (seen !== undefined) return seen;
        const set = new Nsec3Set(this.out_of_hashes ? [] : nsec3_candidates(z, zone_name), this);
        this.sets.set(z, set);
        return set;
    }

    // forget drops what is kept of the answer at hand.
    forget(): void {
        this.sets.clear();
    }

    // of returns H(name) under params, or null when there is none.
    of(name: string, params: Nsec3Params): Uint8Array | null {
        if (this.out_of_hashes) return null;
        const key = `${params.key}/${name}`;
        const seen = this.computed.get(key);
        if (seen !== undefined) return seen;
        if (this.computed.size >= MAX_NSEC3_HASHES) {
            this.out_of_hashes = true;
            return null;
        }
        const hash = hash_or_null(name, params);
        this.computed.set(key, hash);
        return hash;
    }
}

function hash_or_null(name: string, params: Nsec3Params): Uint8Array | null {
    try {
        return DNSRR_NSEC3.compute_hash(name, NSEC3_HASH_SHA1, params.iterations, params.salt);
    } catch {
        return null; // name has no wire form
    }
}

// Nsec3Set holds NSEC3s of a zone for the names to be tested against them.
// A name is hashed with the parameters of all of them, never of a part, so
// neither the number of hashes nor the verdict depends on the order of the
// records. It is empty when hashes is exhausted.
export class Nsec3Set {
    private readonly params:   Nsec3Params[] = []; // the distinct ones
    private readonly records:  { candidate: Nsec3Candidate; params: number }[] = [];
    private readonly by_owner = new Map<string, Nsec3Candidate[]>();

    constructor(candidates: Iterable<Nsec3Candidate>, private readonly hashes: Nsec3Hashes) {
        if (hashes.exhausted) return;
        const index = new Map<string, number>();
        for (const candidate of candidates) {
            const { iterations, salt } = candidate.nsec3;
            const key = `${iterations}/${hex(salt)}`;
            let i = index.get(key);
            if (i === undefined) {
                i = this.params.push({ key, iterations, salt }) - 1;
                index.set(key, i);
            }
            this.records.push({ candidate, params: i });
            const owner = `${i}/${hex(candidate.ownerHash)}`;
            const same = this.by_owner.get(owner);
            if (same) same.push(candidate);
            else this.by_owner.set(owner, [candidate]);
        }
    }

    // matching returns the NSEC3s whose owner hash is H(name). Their
    // signatures are not looked at.
    matching(name: string): Nsec3Candidate[] {
        return this.hashes_of(name).flatMap((hash, i) => this.by_owner.get(`${i}/${hex(hash)}`) ?? []);
    }

    // covering returns the NSEC3s whose range has H(name). Their signatures
    // are not looked at.
    covering(name: string): Nsec3Candidate[] {
        const hashes = this.hashes_of(name);
        if (hashes.length === 0) return [];
        return this.records
            .filter(({ candidate: c, params }) => c.nsec3.covers_hash(c.ownerHash, hashes[params]))
            .map(({ candidate }) => candidate);
    }

    // hashes_of returns H(name) under each of this.params, or nothing when
    // the hashes are exhausted or name has none.
    private hashes_of(name: string): Uint8Array[] {
        const out: Uint8Array[] = [];
        for (const p of this.params) {
            const hash = this.hashes.of(name, p);
            if (hash === null) return [];
            out.push(hash);
        }
        return out;
    }
}