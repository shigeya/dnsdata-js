// DNSSEC Zone methods
//
// Ported from wide-cpp-lib/wide/dns/dnssec_zone.hpp / dnssec_zone.cpp

import { WireBuilder, compare_uint8arrays } from '../wire/dns_wire_util';
import { canonical_name } from '../wire/canonical_name';
import { canonical_rdata } from '../wire/canonical_rdata';
import { domain_name2wire } from '../wire/dns_wire';
import { StringToRRType, RRTypeName } from '../types/dns_type_table';
import { Zone, ResourceRecord, ResourceRecordHandler } from '../zone/dns_zone';
import { Registry, default_registry } from '../zone/registry';
import { DNSZoneRDataFormatError } from '../dns_exception';
import { serial_sub, unix_seconds } from './clock';
import { DNSKey, RRSig, DNSRR_DS } from './dnssec_rr';
import { equal_canonical_names, label_count, last_n_labels, signer_contains, wildcard_at } from './dnssec_util';
import { SigResult, SigStatus, as_error, rrset_verified, signs_zone_data, verify_with_any } from './sigcheck';
import { VerifiedSignatures, verify_with } from './verified_signatures';
// As of P8, RR handler registration is opt-in via registerAllHandlers()
// (or the per-pkg register_dnssec_handlers / register_legacy_handlers
// functions). Importing this file no longer triggers any registration.

export enum KeyVerifyMode {
    None = 0,
    ZSK  = 0x01,
    KSK  = 0x02,
    CSK  = 0x04,
}

// Octets of RDLENGTH that prefix each RR body built by get_wire_body.
const RDLENGTH_OCTETS = 2;

// The types register_dnssec_handlers installs.
const DNSSEC_HANDLER_TYPES: ReadonlySet<number> = new Set(
    ['DNSKEY', 'CDNSKEY', 'RRSIG', 'DS', 'CDS', 'NSEC', 'NSEC3', 'NSEC3PARAM'].map((t) => StringToRRType(t)));

// registration_for names the call that registers an encoder for type,
// in the default registry or (own_registry) in the zone's own one.
function registration_for(type: number, own_registry: boolean): string {
    if (own_registry) {
        return DNSSEC_HANDLER_TYPES.has(type)
            ? 'register_dnssec_handlers_into(registry)'
            : 'register_legacy_handlers_into(registry) on the zone\'s registry, e.g. VerifierOptions.zoneHandlers';
    }
    return DNSSEC_HANDLER_TYPES.has(type)
        ? 'register_dnssec_handlers()'
        : 'registerAllHandlers() or register_legacy_handlers()';
}

// key_identity names one exact DNSKEY: its owner (case-insensitive) and
// its whole RDATA (flags, protocol, algorithm, public key). Two keys
// that share a key tag but differ in any RDATA octet differ here.
function key_identity(key: DNSKey): string {
    return [
        canonical_name(key.label),
        key.flags,
        key.protocol,
        key.algorithm,
        Buffer.from(key.key_data).toString('hex'),
    ].join(' ');
}

// Record handlers (DNSKEY, RRSIG, DS, ...) are resolved through the
// zone's Registry ([DNSSecZone.set_registry]; the default registry when
// none is set), both for lookups and for the RDATA encoding of digest
// targets.
export class DNSSecZone extends Zone {
    private seps: string[] = [];
    private trusted_keys: Set<string> = new Set();
    private _parent: DNSSecZone | null = null;
    private _now: (() => Date) | null = null;
    private _registry: Registry | null = null;
    private _verified: VerifiedSignatures | null = null; // null: each signature is computed

    get parent(): DNSSecZone | null { return this._parent; }
    set parent(zone: DNSSecZone | null) { this._parent = zone; }

    // set_registry makes the zone resolve record handlers through
    // registry; null means default_registry(). Fill it with
    // register_dnssec_handlers_into (and register_legacy_handlers_into
    // for the zone types). Ports dnsdata-go `Zone.SetRegistry`.
    set_registry(registry: Registry | null): void {
        this._registry = registry;
    }

    // get_registry returns the registry the zone resolves handlers
    // through.
    get_registry(): Registry {
        return this._registry ?? default_registry();
    }

    // handler returns rr's handler from the zone's registry, or null when
    // there is none or the value of rr does not parse: such a record is
    // skipped like one of a type without a handler, and an RRset that
    // holds one does not encode, so it does not verify.
    handler(rr: ResourceRecord): ResourceRecordHandler | null {
        try {
            return rr.get_handler(this.get_registry());
        } catch {
            return null;
        }
    }

    // set_clock makes [verify_rrsig] reject an RRSIG whose validity
    // window (RFC 4034 §3.1.5, RFC 4035 §5.3.1) does not contain now().
    // Both ends are inclusive. With no clock set (the default, or null)
    // the window is not checked. When now returns an invalid Date, the
    // checks throw a TypeError. Ports dnsdata-go `Zone.SetClock`.
    set_clock(now: (() => Date) | null): void {
        this._now = now;
    }

    // set_verified_signatures makes the zone's RRSIG checks remember in
    // verified the signatures that verify, and skip the public-key
    // computation for those it holds already. The outcomes are the same as
    // without it. With null (the default), or undefined, every signature
    // is computed. Any other value that is not a VerifiedSignatures throws
    // a TypeError. Ports dnsdata-go `Zone.SetVerifiedSignatures`.
    set_verified_signatures(verified: VerifiedSignatures | null): void {
        if (verified != null && !(verified instanceof VerifiedSignatures)) {
            throw new TypeError('set_verified_signatures: not a VerifiedSignatures');
        }
        this._verified = verified ?? null;
    }

    // validity_status places the zone's clock against rrsig's window
    // (both ends inclusive). Verified means inside, or no clock set.
    private validity_status(rrsig: RRSig): SigStatus {
        if (this._now === null) return SigStatus.Verified;
        const t = unix_seconds(this._now);
        if (t < 0 || serial_sub(t, rrsig.inception) < 0) return SigStatus.NotYetValid;
        if (serial_sub(rrsig.expire, t) < 0) return SigStatus.Expired;
        return SigStatus.Verified;
    }

    // add_sep marks name as a secure entry point. The mark is
    // informational only: it does not authenticate any key. Use
    // [add_trusted_key] for the specific keys that are trusted.
    add_sep(name: string): void {
        this.seps.push(name);
    }

    is_secure_entry_point(name: string): boolean {
        return this.seps.indexOf(name) !== -1;
    }

    // add_trusted_key records key as authenticated from outside the
    // zone: it matched a configured trust anchor, or a DS record of the
    // already-validated parent DS rrset. [verify_ksk] accepts exactly
    // these keys (owner + full RDATA), never another key that only
    // shares the owner name or the key tag.
    add_trusted_key(key: DNSKey): void {
        this.trusted_keys.add(key_identity(key));
    }

    is_trusted_key(key: DNSKey): boolean {
        return this.trusted_keys.has(key_identity(key));
    }

    // find_rrsigs returns the RRSIGs that cover the (name, type_covered)
    // rrset. A signer, when given, additionally filters by signer name,
    // compared as a DNS name (case-insensitively, with or without the
    // final dot).
    find_rrsigs(name: string, type_covered: number, signer?: string): RRSig[] {
        const rrsig_type = StringToRRType('RRSIG');
        const candidates = this.find_rrset(name, rrsig_type);
        // An RRSIG of another class than the RRset is not one over it (RFC
        // 4035 §5.3.1, dnsdata-go UF-069). Without an RRset, those of every
        // class are returned.
        const covered = this.find_rrset(name, type_covered);
        const result: RRSig[] = [];

        for (const rr of candidates) {
            if (covered.length > 0 && rr.rrclass !== covered[0].rrclass) continue;
            const handler = this.handler(rr);
            if (handler instanceof RRSig && handler.type_covered === type_covered) {
                if (!signer || equal_canonical_names(handler.signer, signer)) {
                    result.push(handler);
                }
            }
        }
        return result;
    }

    // find_dnskeys returns every DNSKEY at signer_name matching keytag
    // and algorithm (each filter applies only when given). Key tags
    // are not unique (RFC 4034 Appendix B), so a verifier must try
    // every candidate.
    find_dnskeys(signer_name: string, keytag?: number, algorithm?: number): DNSKey[] {
        const dnskey_type = StringToRRType('DNSKEY');
        const result: DNSKey[] = [];
        for (const rr of this.find_rrset(signer_name, dnskey_type)) {
            const handler = this.handler(rr);
            if (!(handler instanceof DNSKey)) continue;
            if (keytag !== undefined && handler.key_tag !== keytag) continue;
            if (algorithm !== undefined && handler.algorithm !== algorithm) continue;
            result.push(handler);
        }
        return result;
    }

    // find_dnskey returns the first DNSKEY found by [find_dnskeys], or
    // null. Do not use it to pick the key that verifies an RRSIG.
    find_dnskey(signer_name: string, keytag?: number): DNSKey | null {
        return this.find_dnskeys(signer_name, keytag)[0] ?? null;
    }

    // Build the data-to-sign per RFC4034 Section 6.2. Returns null when no
    // rrset is there, or when its records are of more than one class: an
    // RRset has one (RFC 2181 §5), which the signature covers.
    create_digest_target(rrsig: RRSig, name: string, type: number): Uint8Array | null {
        return digest_target_of(this.canonical_rrset(name, type), rrsig);
    }

    // canonical_rrset returns the (name, type) rrset in the form its
    // RRSIGs cover, or null when there is none to cover.
    private canonical_rrset(name: string, type: number): CanonicalRRset | null {
        const rrset = this.find_rrset(name, type);
        if (rrset.length === 0) return null;
        if (rrset.some((rr) => rr.rrclass !== rrset[0].rrclass)) return null;
        try {
            return { name, first: rrset[0], bodies: canonical_rrset_order(rrset.map((rr) => this.wire_body(rr))) };
        } catch (e: unknown) {
            return { name, first: rrset[0], bodies: [], error: as_error(e) };
        }
    }

    // wire_body returns RDLENGTH || RDATA of rr, with the RDATA in canonical
    // form: a record held as octets is encoded with its names as received.
    // Throws when it does not encode.
    private wire_body(rr: ResourceRecord): Uint8Array {
        const builder = new WireBuilder();
        rr.get_wire_body(builder, this.get_registry());
        if (builder.length >= RDLENGTH_OCTETS) {
            const body = builder.build();
            const rdata = canonical_rdata(rr.type, body.subarray(RDLENGTH_OCTETS));
            return concat([body.subarray(0, RDLENGTH_OCTETS), rdata]);
        }
        const own = this.get_registry() !== default_registry();
        throw new DNSZoneRDataFormatError(
            `no encoder for ${rr.label} ${RRTypeName(rr.type)} (call ${registration_for(rr.type, own)}, ` +
            'or keep the received RDATA with new_resource_record_with_rdata)');
    }

    // check_rrsig checks one RRSIG against the rrset it covers and
    // reports why it failed. verify_rrsig decides the same, reduced to a
    // bool.
    //
    // The checks run in this order, the first failing one deciding the
    // status: validity window (only with a clock, [set_clock]); signer
    // containment (Invalid when the owner name the RRSIG rebuilds is not
    // at or below its signer, see [signer_contains]); key lookup by
    // signer, key tag and algorithm ([find_dnskeys]), without the keys
    // that are not zone keys ([signs_zone_data]); key mode, which keeps
    // the candidate keys mode accepts ([keys_for_mode]; NoMatchingKey
    // when none is left); signature. The signature is
    // always checked, in every mode, and verifies when it verifies under
    // any one of the remaining keys (key tags collide); otherwise the
    // status and error are those of the first key. The SEP flag plays no
    // part (RFC 4034 §2.1.1). Ports dnsdata-go `Zone.CheckRRSIG`.
    check_rrsig(name: string, type: number, rrsig: RRSig,
                mode: KeyVerifyMode = KeyVerifyMode.None): SigResult {
        return this.check_rrsig_over(name, rrsig, mode, () => this.canonical_rrset(name, type));
    }

    // check_rrsig_over is check_rrsig over the rrset at name that covered
    // returns, which is called only when there is a key to check it with.
    private check_rrsig_over(name: string, rrsig: RRSig, mode: KeyVerifyMode,
                             covered: () => CanonicalRRset | null): SigResult {
        const validity = this.validity_status(rrsig);
        if (validity !== SigStatus.Verified) return { rrsig, status: validity };
        if (!signer_contains(name, rrsig.signer, rrsig.labels)) return { rrsig, status: SigStatus.Invalid };

        const candidates = this.find_dnskeys(rrsig.signer, rrsig.key_tag, rrsig.algorithm).filter(signs_zone_data);
        const { keys, error } = this.keys_for_mode(candidates, mode);
        if (keys.length === 0) return with_error({ rrsig, status: SigStatus.NoMatchingKey }, error);

        let digest_target: Uint8Array | null;
        try {
            digest_target = digest_target_of(covered(), rrsig);
        } catch (e: unknown) {
            return { rrsig, status: SigStatus.Invalid, error: as_error(e) };
        }
        if (!digest_target) return { rrsig, status: SigStatus.Invalid };
        return { rrsig, ...verify_with_any(keys, verify_with(this._verified, digest_target, rrsig.signature)) };
    }

    // check_rrset checks every RRSIG over (name, type), optionally
    // filtered by signer, and returns one result per RRSIG in zone
    // order. Unlike verify_rrset it does not stop at the first signature
    // that verifies; rrset_verified folds the results into verify_rrset's
    // answer. Ports dnsdata-go `Zone.CheckRRSet`.
    check_rrset(name: string, type: number,
                mode: KeyVerifyMode = KeyVerifyMode.None, signer?: string): SigResult[] {
        let made: CanonicalRRset | null | undefined;
        const covered = (): CanonicalRRset | null => {
            if (made === undefined) made = this.canonical_rrset(name, type);
            return made;
        };
        return this.find_rrsigs(name, type, signer).map((rrsig) => this.check_rrsig_over(name, rrsig, mode, covered));
    }

    // Verify a single RRSIG: check_rrsig reduced to a bool. Throws the
    // error check_rrsig met (an unsupported algorithm, a malformed key,
    // an rrset that does not encode) when the RRSIG did not verify.
    verify_rrsig(name: string, type: number, rrsig: RRSig,
                 mode: KeyVerifyMode = KeyVerifyMode.None): boolean {
        const r = this.check_rrsig(name, type, rrsig, mode);
        if (r.status === SigStatus.Verified) return true;
        if (r.error !== undefined) throw r.error;
        return false;
    }

    // keys_for_mode keeps the candidate keys (all with the RRSIG's
    // signer, key tag and algorithm) that mode accepts as signers, with
    // the first error met while deciding. No key's SEP flag is consulted.
    //   None — every key (the caller has authenticated the DNSKEY rrset).
    //   KSK  — the authenticated keys ([verify_ksk]).
    //   ZSK  — every key, when the DNSKEY rrset at the signer (which
    //          holds them all) verifies in KSK mode; otherwise none.
    //   CSK  — as ZSK, or else the authenticated keys.
    //   any other value — none (fails closed).
    private keys_for_mode(keys: DNSKey[], mode: KeyVerifyMode): { keys: DNSKey[]; error?: Error } {
        if (keys.length === 0) return { keys: [] };
        switch (mode) {
        case KeyVerifyMode.None:
            return { keys };
        case KeyVerifyMode.KSK:
            return this.authenticated_keys(keys);
        case KeyVerifyMode.ZSK: {
            const zsk = this.dnskey_rrset_verified(keys[0].label);
            return zsk.verified ? { keys } : with_error({ keys: [] }, zsk.error);
        }
        case KeyVerifyMode.CSK: {
            const zsk = this.dnskey_rrset_verified(keys[0].label);
            if (zsk.verified) return { keys };
            const ksks = this.authenticated_keys(keys);
            return with_error({ keys: ksks.keys }, zsk.error ?? ksks.error);
        }
        default:
            return { keys: [] };
        }
    }

    // authenticated_keys keeps the keys verify_ksk accepts, with the
    // first error met.
    private authenticated_keys(keys: DNSKey[]): { keys: DNSKey[]; error?: Error } {
        const out: DNSKey[] = [];
        let first: Error | undefined;
        for (const k of keys) {
            try {
                if (this.verify_ksk(k)) out.push(k);
            } catch (e: unknown) {
                first ??= as_error(e);
            }
        }
        return with_error({ keys: out }, first);
    }

    // dnskey_rrset_verified checks the DNSKEY rrset at owner in KSK mode.
    private dnskey_rrset_verified(owner: string): { verified: boolean; error?: Error } {
        return rrset_verified(this.check_rrset(owner, StringToRRType('DNSKEY'), KeyVerifyMode.KSK));
    }

    // Verify RRSIGs for an RRset (RFC 4035 §5.3.3: any-valid semantics,
    // so a failed RRSIG is not evidence that the rrset is bogus while
    // another verifies): rrset_verified over check_rrset. Throws the
    // first error met when none verified.
    verify_rrset(name: string, type: number,
                 mode: KeyVerifyMode = KeyVerifyMode.None,
                 signer?: string): boolean {
        const { verified, error } = rrset_verified(this.check_rrset(name, type, mode, signer));
        if (verified) return true;
        if (error !== undefined) throw error;
        return false;
    }

    // verify_ksk reports whether dnskey is authenticated from outside
    // the zone (a trusted key, or a DS match in the parent).
    verify_ksk(dnskey: DNSKey): boolean {
        return this.verify_delegation_signer(dnskey);
    }

    // verify_zsk reports whether the DNSKEY rrset holding dnskey
    // verifies under an authenticated key ([verify_ksk]).
    verify_zsk(dnskey: DNSKey): boolean {
        return this.verify_rrset(dnskey.label, StringToRRType('DNSKEY'), KeyVerifyMode.KSK);
    }

    // Verify DS RRset RRSIG using parent zone's keys
    verify_ds_rrset(child_name: string): boolean {
        if (!this._parent) return false;
        return this._parent.verify_rrset(child_name, StringToRRType('DS'));
    }

    // verify_delegation_signer reports whether dnskey is authenticated:
    // it was added with [add_trusted_key], or its DS digest matches a DS
    // record at its owner in the parent zone. The caller must have
    // validated that parent DS rrset. The zone's own DS records (which
    // nothing has validated) and its SEP marks are not consulted.
    verify_delegation_signer(dnskey: DNSKey): boolean {
        if (this.is_trusted_key(dnskey)) return true;

        // RFC 4035: DS records reside in the parent zone
        if (!this._parent) return false;
        const ds_type = StringToRRType('DS');
        const ds_records = this._parent.find_rrset(dnskey.label, ds_type);
        if (ds_records.length === 0) return false;

        // RFC 4035: any-valid semantics — at least one supported DS must match
        for (const ds_rr of ds_records) {
            const handler = this.handler(ds_rr);
            // Support DS digest types: 1 (SHA-1), 2 (SHA-256), 4 (SHA-384)
            if (handler instanceof DNSRR_DS && (handler.digest_type === 1 || handler.digest_type === 2 || handler.digest_type === 4)) {
                if (this.verify_delegation_signer_with_ds(dnskey, handler)) {
                    return true;
                }
            }
        }
        return false;
    }

    verify_delegation_signer_with_ds(dnskey: DNSKey, ds: DNSRR_DS): boolean {
        if (dnskey.algorithm !== ds.algorithm) return false;
        const key_digest = dnskey.get_ds_digest_data();
        return ds.verify_digest(key_digest);
    }

    // Sign an RRset and return a new RRSIG ResourceRecord.
    //
    // labelsOverride, when supplied, replaces the RRSIG's Labels count
    // before digest computation. Used to emulate authoritative-server
    // wildcard expansion (RFC 4035 §5.3.2): the rrset itself lives at a
    // synthesised qname, but the signer wrote Labels = closest-encloser
    // label count so validators can detect the synthesis. Without the
    // override, [RRSig] derives Labels from the owner name and the
    // digest target lands at the synthesised qname instead of the
    // wildcard owner.
    sign_rr(label: string, ttl: number, type: number,
            key: DNSKey, inception: number, expire: number,
            labelsOverride?: number): ResourceRecord | null {
        const rrsig = new RRSig(null, label, ttl, type, inception, expire, key);
        if (labelsOverride !== undefined) {
            rrsig.labels = labelsOverride;
        }

        const digest_target = this.create_digest_target(rrsig, label, type);
        if (!digest_target) return null;

        const signature = key.sign(digest_target);

        // Reconstruct the RRSIG with signature in its value string
        const sig_b64 = Buffer.from(signature).toString('base64');
        const rrsig_value = `${RRTypeName(type)} ${key.algorithm} ${rrsig.labels} ` +
            `${ttl} ${expire} ${inception} ${key.key_tag} ${key.label} ${sig_b64}`;

        return new ResourceRecord(label, ttl, 'IN', 'RRSIG', rrsig_value);
    }
}

// with_error returns value with its error property set when error is.
function with_error<T extends object>(value: T, error: Error | undefined): T & { error?: Error } {
    return error === undefined ? value : { ...value, error };
}

// CanonicalRRset is an rrset in the form its RRSIGs cover: what is the same
// for all of them, so that an rrset with many is encoded and sorted once.
interface CanonicalRRset {
    readonly name:   string;
    readonly first:  ResourceRecord;
    readonly bodies: readonly Uint8Array[]; // canonical_rrset_order
    readonly error?: Error;                 // why the bodies could not be made
}

// digest_target_of returns what rrsig covers of rrset; see
// [DNSSecZone.create_digest_target].
function digest_target_of(rrset: CanonicalRRset | null, rrsig: RRSig): Uint8Array | null {
    if (rrset === null) return null;
    const { name, first, bodies, error } = rrset;

    // RFC 4035 §5.3.2: when the covering RRSIG's Labels count is
    // fewer than the rrset's owner-name label count, the answer was
    // produced by wildcard expansion. The validator reconstructs
    // the original wildcard owner ("*." + the right-most
    // rrsig.labels labels of name) and computes the digest header
    // with that owner instead of the synthesised qname — otherwise
    // the digest target won't match the one the authoritative
    // signer produced. Signers that set Labels correctly produce
    // matching digests; same function, same semantics on both sides.
    const owner = rrsig.labels < label_count(name) ? wildcard_at(last_n_labels(name, rrsig.labels)) : first.label;
    const header = wire_header_for_owner(owner, first.type, first.rrclass, rrsig.original_ttl);
    if (error !== undefined) throw error;

    // Assemble: RRSIG RDATA (no sig) + for each sorted body: header + originalTTL + body
    return concat([rrsig.get_rdata_digest_target(), ...bodies.flatMap((body) => [header, body])]);
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
    const out = new Uint8Array(parts.reduce((octets, part) => octets + part.length, 0));
    let at = 0;
    for (const part of parts) {
        out.set(part, at);
        at += part.length;
    }
    return out;
}

// canonical_rrset_order returns the RR bodies (each RDLENGTH || RDATA)
// in RFC 4034 §6.3 canonical order: sorted by the RDATA alone, so the
// RDLENGTH prefix does not take part ("absence of an octet sorts
// before a zero octet"), with duplicate RRs removed. Duplicates arise
// when two responses deposit the same record, e.g. one NSEC answering
// both a DS probe and the leaf query. dnsdata-go UF-005.
function canonical_rrset_order(bodies: readonly Uint8Array[]): Uint8Array[] {
    const sorted = [...bodies].sort((a, b) =>
        compare_uint8arrays(a.subarray(RDLENGTH_OCTETS), b.subarray(RDLENGTH_OCTETS)));
    return sorted.filter((body, i) => i === 0 || compare_uint8arrays(body, sorted[i - 1]) !== 0);
}

// wire_header_for_owner emits the canonical RR-header bytes
// (owner_name(wire) + type(uint16) + class(uint16) + ttl(uint32)) for an
// explicit owner, which wildcard reconstruction makes another than the
// rrset's literal one.
function wire_header_for_owner(owner: string, rrtype: number, rrclass: number, ttl: number): Uint8Array {
    const builder = new WireBuilder();
    builder.append_bytes(domain_name2wire(owner));
    builder.append_uint16(rrtype);
    builder.append_uint16(rrclass);
    builder.append_uint32(ttl);
    return builder.build();
}
