// The signature checks of one validate() call.
// Ports dnsdata-go `verifier/sig_checks.go`.

import * as crypto from 'crypto';
import { DNSSecZone, KeyVerifyMode } from '../dnssec/dnssec_zone';
import { equal_canonical_names, rrsig_labels } from '../dnssec/dnssec_util';
import { DNSKey } from '../dnssec/dnskey';
import { RRSig } from '../dnssec/rrsig';
import { SigResult, SigStatus, SigVerdict } from '../dnssec/sigcheck';
import { StringToRRType } from '../types/dns_type_table';
import { canonical_name } from '../wire/canonical_name';
import { domain_name2wire } from '../wire/dns_wire';
import { WireBuilder, compare_uint8arrays } from '../wire/dns_wire_util';
import { ResourceRecord } from '../zone/dns_zone';

const TYPE_RRSIG  = StringToRRType('RRSIG');
const TYPE_DNSKEY = StringToRRType('DNSKEY');

// The largest number of signature checks made during one validate() call. A
// check is one RRSIG under one DNSKEY with its key tag, or an RRSIG without
// such a key, or one DNSKEY against a DS with its key tag. Key tags are not
// unique (RFC 4034 §8), so a zone can have any number of keys that each of
// its signatures has to be tried under, and the responses must not choose
// the number of checks freely.
//
// The answers of signed zones stay below it. A walk makes some 10 checks for
// a name, and the most when it follows MAX_ALIAS_HOPS aliases: some 130 with
// every RRset signed four times (two algorithms, and a key of each being
// replaced). With names of the most labels, each with an NSEC3 of its own,
// it is 1,240, or 2,442 with every RRset signed twice, and 2,936 when the
// server also signs each answer anew.
export const MAX_SIG_CHECKS = 3000;

// How much of an RRset, in the form that is signed, counts as one check:
// each hashes all of it. So does finding the checks made of it before, which
// counts what is beyond the first of these units in each answer that carries
// the RRset. Few RRsets are larger, but one whose names were compressed can be
// some 30 times the message it came in.
const SIG_CHECK_OCTETS = 65536;

// CheckedRRset is the outcome of the checks of an RRset: one result per
// RRSIG, and the RRSIGs that verify.
export interface CheckedRRset {
    readonly results:  readonly SigResult[];
    readonly verified: readonly RRSig[];
}

const UNCHECKED: CheckedRRset = { results: [], verified: [] };

// ZoneKeys are the keys that may sign the data of a zone.
interface ZoneKeys {
    readonly id:      string;                                 // names their content
    readonly trusted: readonly DNSKey[];                      // those that may sign the DNSKEY RRset
    readonly by_tag:  ReadonlyMap<string, readonly ResourceRecord[]>; // the DNSKEY RRset, once it has verified
}

const NO_KEYS: ZoneKeys = { id: '', trusted: [], by_tag: new Map() };

const tag_of = (key: { key_tag: number; algorithm: number }): string => `${key.key_tag}/${key.algorithm}`;

// CheckRef refers to an RRset of a zone, to be checked in mode under the
// keys of the zone named signer.
interface CheckRef {
    readonly zone:   DNSSecZone;
    readonly signer: string;
    readonly owner:  string; // canonical
    readonly rrtype: number;
    readonly mode:   KeyVerifyMode;
}

const rrset_of = (ref: CheckRef): ResourceRecord[] => ref.zone.find_rrset(ref.owner, ref.rrtype);

interface SignedRR {
    readonly rr:  ResourceRecord;
    readonly sig: RRSig;
}

// SigChecker makes the signature checks of one validate() call, up to
// MAX_SIG_CHECKS. The checks of an RRset are counted before any is made, and
// a signature over the same RRset under the same keys is checked once,
// however many answers carry it. Past the limit it is exhausted: nothing
// verifies, and the verdict is Bogus whatever has verified before.
//
// new_zone makes the zones the checks are made in. Without it the checker is
// that of a proof function called outside validate(): the keys are then
// those the zone checked holds.
export class SigChecker {
    private used = 0;
    private unnamed = 0; // how many contents have no name, see content_id
    private readonly keys = new Map<string, ZoneKeys>(); // by canonical zone name
    private readonly made = new Map<string, SigVerdict>(); // by the name of the check
    // the RRsets of the answer at hand
    private readonly checked = new Map<DNSSecZone, Map<string, CheckedRRset>>();

    constructor(private readonly new_zone?: () => DNSSecZone) {}

    get exhausted(): boolean {
        return this.used > MAX_SIG_CHECKS;
    }

    // take counts n checks. It returns false when they are more than are
    // left; the checker is then exhausted.
    take(n: number): boolean {
        this.used += n;
        return !this.exhausted;
    }

    // trust sets the keys that may sign the DNSKEY RRset of the zone named
    // name, for a check in KeyVerifyMode.KSK.
    trust(name: string, ksks: readonly DNSKey[]): void {
        const rdatas = ksks.map((key) => {
            const builder = new WireBuilder();
            key.get_wire_body(builder);
            return builder.build();
        });
        this.keys.set(canonical_name(name), { ...NO_KEYS, id: this.content_id(name, { parts: rdatas, all: true }), trusted: ksks });
    }

    // set_keys sets the keys of the zone named name: the DNSKEY RRset there
    // in z, which has verified.
    set_keys(z: DNSSecZone, name: string): void {
        const rrset = z.find_rrset(name, TYPE_DNSKEY);
        const by_tag = new Map<string, ResourceRecord[]>();
        for (const rr of rrset) {
            const key = z.handler(rr);
            if (!(key instanceof DNSKey)) continue;
            // In place: any number of keys can have one tag.
            const same_tag = by_tag.get(tag_of(key));
            if (same_tag === undefined) by_tag.set(tag_of(key), [rr]);
            else same_tag.push(rr);
        }
        this.keys.set(canonical_name(name), { ...NO_KEYS, id: this.content_id(name, content_of(z, rrset)), by_tag });
    }

    // forget drops what is kept of the answer at hand. The checks made of it
    // are not made again.
    forget(): void {
        this.checked.clear();
    }

    // check checks every RRSIG by signer over the (owner, rrtype) RRset of z,
    // an answer of the zone of that name, whose keys have been set.
    check(z: DNSSecZone, signer: string | undefined, owner: string, rrtype: number,
          mode: KeyVerifyMode): CheckedRRset {
        if (this.exhausted) return UNCHECKED;
        const of_zone = this.checked.get(z) ?? new Map<string, CheckedRRset>();
        const key = `${mode} ${rrtype} ${canonical_name(owner)} ${signer ?? ''}`;
        const seen = of_zone.get(key);
        if (seen !== undefined) return seen;

        const results = this.new_zone === undefined || signer === undefined
            ? this.check_in_place(z, signer, owner, rrtype, mode)
            : this.check_apart(this.new_zone, { zone: z, signer, owner: canonical_name(owner), rrtype, mode });
        if (results === null) return UNCHECKED;
        const verified = results.filter((r) => r.status === SigStatus.Verified).map((r) => r.rrsig);
        const checked = { results, verified };
        of_zone.set(key, checked);
        this.checked.set(z, of_zone);
        return checked;
    }

    // verified returns the RRSIGs over the (owner, rrtype) RRset of z, an
    // answer of the zone named signer, that signer (any, when undefined) made
    // and that verify.
    verified(z: DNSSecZone, signer: string | undefined, owner: string, rrtype: number): readonly RRSig[] {
        return this.check(z, signer, owner, rrtype, KeyVerifyMode.None).verified;
    }

    // verifies_in reports whether the (owner, rrtype) rrset of z, an answer
    // of the zone named zone_name, verifies as a record of owner itself:
    // under an RRSIG whose signer is zone_name (RFC 4035 §5.3.1) and whose
    // Labels field is that of owner. An rrset expanded from a wildcard
    // verifies with a smaller one, but an NSEC or NSEC3 then says nothing
    // about owner. A check that cannot be carried out counts as not verified.
    verifies_in(z: DNSSecZone, zone_name: string, owner: string, rrtype: number): boolean {
        const sigs = this.verified(z, zone_name, owner, rrtype);
        if (sigs.length === 0) return false; // most records of an answer made to be slow, so before the labels
        const labels = rrsig_labels(owner);
        return sigs.some((sig) => sig.labels === labels);
    }

    // check_in_place checks the RRset with the keys that z holds. It returns
    // null, having made no check, when they are more than are left.
    private check_in_place(z: DNSSecZone, signer: string | undefined, owner: string, rrtype: number,
                           mode: KeyVerifyMode): SigResult[] | null {
        const cost = cost_of(canonical_name(owner), content_of(z, z.find_rrset(owner, rrtype)));
        for (const sig of z.find_rrsigs(owner, rrtype, signer)) {
            const keys = z.find_dnskeys(sig.signer, sig.key_tag, sig.algorithm).length;
            if (!this.take(Math.max(1, keys * cost))) return null;
        }
        return z.check_rrset(owner, rrtype, mode, signer);
    }

    // check_apart checks the RRset ref with the keys set for its signer, but
    // for the checks made before. It returns null, having made no check, when
    // they are more than are left.
    private check_apart(new_zone: () => DNSSecZone, ref: CheckRef): SigResult[] | null {
        const sigs = rrsigs_over(ref.zone, ref.owner, ref.rrtype, ref.signer);
        if (sigs.length === 0) return [];
        const keys = this.keys.get(canonical_name(ref.signer)) ?? NO_KEYS;
        const content = content_of(ref.zone, rrset_of(ref));
        const covered = `${ref.mode} ${ref.rrtype} ${keys.id} ${this.content_id(ref.owner, content)}`;
        const names = sigs.map(({ sig }) => `${covered} ${sig.get_value_string()}`);

        // Each check counts cost for every key it may need, and the RRset
        // itself, which was hashed to name them, cost - 1 if they count less.
        const cost = cost_of(ref.owner, content);
        const before = this.used;
        const todo = new Map<string, SignedRR>();
        for (const [i, name] of names.entries()) {
            if (this.made.has(name) || todo.has(name)) continue;
            if (!this.take(Math.max(1, candidates(keys, ref, sigs[i].sig) * cost))) return null;
            todo.set(name, sigs[i]);
        }
        const rest = cost - 1 - (this.used - before);
        if (rest > 0 && !this.take(rest)) return null;
        if (todo.size > 0) this.make_checks(new_zone(), ref, keys, todo);
        return names.map((name, i) => ({ rrsig: sigs[i].sig, ...this.made.get(name) ?? { status: SigStatus.Invalid } }));
    }

    // make_checks makes the checks todo, of RRSIGs over the RRset ref, in z,
    // an empty zone: what they are made of goes into it, and nothing else of
    // the answer.
    private make_checks(z: DNSSecZone, ref: CheckRef, keys: ZoneKeys, todo: ReadonlyMap<string, SignedRR>): void {
        for (const { rr } of todo.values()) z.add_rr(rr);
        for (const rr of rrset_of(ref)) z.add_rr(rr);
        add_keys(z, keys, ref, [...todo.values()]);
        const results = new Map(z.check_rrset(ref.owner, ref.rrtype, ref.mode, ref.signer)
            .map(({ rrsig, ...verdict }) => [rrsig, verdict]));
        for (const [name, { sig }] of todo) {
            this.made.set(name, results.get(sig) ?? { status: SigStatus.Invalid });
        }
    }

    // content_id names the set of parts at owner. The order of the parts and
    // repeated ones make no difference. When they are not all, the name is
    // one that no other set has.
    private content_id(owner: string, { parts, all }: Content): string {
        if (!all) {
            this.unnamed++;
            return `unnamed-${this.unnamed}`;
        }
        const sorted = [...parts].sort(compare_uint8arrays);
        const distinct = sorted.filter((part, i) => i === 0 || compare_uint8arrays(part, sorted[i - 1]) !== 0);
        const hash = crypto.createHash('sha256');
        for (const part of [Buffer.from(canonical_name(owner), 'utf8'), ...distinct]) {
            const length = Buffer.alloc(4);
            length.writeUInt32BE(part.length);
            hash.update(length).update(part);
        }
        return hash.digest('hex');
    }
}

// Octets of the class and the RDLENGTH in front of the RDATA in what
// content_of returns.
const CONTENT_PREFIX_OCTETS = 4;

// Content is what an RRset is made of.
interface Content {
    readonly parts: readonly Uint8Array[]; // the class, RDLENGTH and RDATA octets of each record
    readonly all:   boolean;               // false when they stop at a record that cannot be encoded
}

// content_of returns the content of rrset, records of z.
function content_of(z: DNSSecZone, rrset: readonly ResourceRecord[]): Content {
    const parts: Uint8Array[] = [];
    for (const rr of rrset) {
        const builder = new WireBuilder();
        builder.append_uint16(rr.rrclass);
        try {
            rr.get_wire_body(builder, z.get_registry());
        } catch {
            return { parts, all: false };
        }
        if (builder.length < CONTENT_PREFIX_OCTETS) return { parts, all: false };
        parts.push(builder.build());
    }
    return { parts, all: true };
}

// owner_octets_of returns the octets of owner in wire form, or the most a name
// can have (RFC 1035 §2.3.4) when it has none.
function owner_octets_of(owner: string): number {
    try {
        return domain_name2wire(owner).length;
    } catch {
        return 255;
    }
}

// cost_of returns what each check over the RRset at owner with that content
// counts, by the size of its records in the form that is signed (RFC 4034
// §3.1.8.1). One that cannot be encoded gets no check as far as a signature,
// but what was encoded of it counts as well.
function cost_of(owner: string, content: Content): number {
    const fixed_octets = 10; // type, class, original TTL and RDLENGTH
    const owner_octets = owner_octets_of(owner);
    const octets = content.parts.reduce(
        (sum, part) => sum + owner_octets + fixed_octets + part.length - CONTENT_PREFIX_OCTETS, 0);
    return Math.max(1, Math.ceil(octets / SIG_CHECK_OCTETS));
}

// rrsigs_over returns the RRSIGs by signer over the (owner, rrtype) RRset of
// z (DNSSecZone.find_rrsigs), with their records.
export function rrsigs_over(z: DNSSecZone, owner: string, rrtype: number, signer: string): SignedRR[] {
    const sigs = new Set(z.find_rrsigs(owner, rrtype, signer));
    return z.find_rrset(owner, TYPE_RRSIG).flatMap((rr) => {
        const sig = z.handler(rr);
        return sig instanceof RRSig && sigs.has(sig) ? [{ rr, sig }] : [];
    });
}

// candidates returns how many of keys sig, over the RRset ref, may have to
// be tried under.
function candidates(keys: ZoneKeys, ref: CheckRef, sig: RRSig): number {
    if (ref.mode === KeyVerifyMode.KSK) {
        return ref.zone.find_dnskeys(ref.signer, sig.key_tag, sig.algorithm).length;
    }
    return keys.by_tag.get(tag_of(sig))?.length ?? 0;
}

// add_keys adds to z those of keys that sigs, over the RRset ref, name.
function add_keys(z: DNSSecZone, keys: ZoneKeys, ref: CheckRef, sigs: readonly SignedRR[]): void {
    for (const key of keys.trusted) z.add_trusted_key(key);
    // The RRset of the keys is in z already.
    if (ref.rrtype === TYPE_DNSKEY && equal_canonical_names(ref.owner, ref.signer)) return;
    for (const tag of new Set(sigs.map(({ sig }) => tag_of(sig)))) {
        for (const rr of keys.by_tag.get(tag) ?? []) z.add_rr(rr);
    }
}
