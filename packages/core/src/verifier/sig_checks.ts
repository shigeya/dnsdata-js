// The signature checks of one validate() call.
// Ports dnsdata-go `verifier/sig_checks.go`.

import { DNSSecZone, KeyVerifyMode } from '../dnssec/dnssec_zone';
import { rrsig_labels } from '../dnssec/dnssec_util';
import { RRSig } from '../dnssec/rrsig';
import { SigResult, SigStatus } from '../dnssec/sigcheck';
import { StringToRRType } from '../types/dns_type_table';
import { canonical_name } from '../wire/canonical_name';
import { ResourceRecord } from '../zone/dns_zone';

const TYPE_RRSIG = StringToRRType('RRSIG');

// The largest number of signature checks made during one validate() call. A
// check is one RRSIG under one DNSKEY with its key tag, or an RRSIG without
// such a key, or one DNSKEY against a DS with its key tag. Key tags are not
// unique (RFC 4034 §8), so a zone can have any number of keys that each of
// its signatures has to be tried under, and the responses must not choose
// the number of checks freely.
//
// The answers of signed zones stay below it. A walk makes some 10 checks for
// a name, and the most when it follows MAX_ALIAS_HOPS aliases: some 600 with
// every RRset signed four times (two algorithms, and a key of each being
// replaced), and 1,292 with names of the most labels, each with an NSEC3 of
// its own.
export const MAX_SIG_CHECKS = 2000;

// CheckedRRset is the outcome of the checks of an RRset: one result per
// RRSIG, and the RRSIGs that verify.
export interface CheckedRRset {
    readonly results:  readonly SigResult[];
    readonly verified: readonly RRSig[];
}

const UNCHECKED: CheckedRRset = { results: [], verified: [] };

// ZoneState is what the checker knows of one zone.
interface ZoneState {
    // the records added, by content: two that differ in the TTL are the same
    // one (RFC 2181 §5)
    readonly placed:  Set<string>;
    // how many of them are of an RRset, its RRSIGs included
    readonly version: Map<string, number>;
    // the outcome of the checks of an RRset, and the version it is of
    readonly checked: Map<string, { version: number; rrset: CheckedRRset }>;
}

const rrset_key = (owner: string, rrtype: number): string => `${rrtype} ${canonical_name(owner)}`;

// SigChecker makes the signature checks of one validate() call, up to
// MAX_SIG_CHECKS. The checks of an RRset are counted before any is made, and
// an RRset that did not change is not checked again. Past the limit it is
// exhausted: nothing verifies, and the verdict is Bogus whatever has
// verified before.
export class SigChecker {
    private used = 0;
    private readonly zones = new Map<DNSSecZone, ZoneState>();

    get exhausted(): boolean {
        return this.used > MAX_SIG_CHECKS;
    }

    // take counts n checks. It returns false when they are more than are
    // left; the checker is then exhausted.
    take(n: number): boolean {
        this.used += n;
        return !this.exhausted;
    }

    // add_rr adds rr to z. An RRSIG changes the RRset it covers, and is added
    // once: the walk sees the same one in many answers, and each in z is
    // checked.
    add_rr(z: DNSSecZone, rr: ResourceRecord): void {
        const state = this.state_of(z);
        const content = `${rrset_key(rr.label, rr.type)} ${rr.rrclass} ${rr.value}`;
        const is_seen = state.placed.has(content);
        if (!is_seen || rr.type !== TYPE_RRSIG) z.add_rr(rr);
        if (is_seen) return;
        state.placed.add(content);
        const handler = rr.type === TYPE_RRSIG ? z.handler(rr) : null;
        const changed = rrset_key(rr.label, handler instanceof RRSig ? handler.type_covered : rr.type);
        state.version.set(changed, (state.version.get(changed) ?? 0) + 1);
    }

    // check checks every RRSIG by signer over the (owner, rrtype) RRset of z.
    check(z: DNSSecZone, signer: string | undefined, owner: string, rrtype: number,
          mode: KeyVerifyMode): CheckedRRset {
        if (this.exhausted) return UNCHECKED;
        const state = this.state_of(z);
        const rrset = rrset_key(owner, rrtype);
        const version = state.version.get(rrset) ?? 0;
        const key = `${mode} ${rrset} ${signer ?? ''}`;
        const seen = state.checked.get(key);
        if (seen?.version === version) return seen.rrset;
        for (const sig of z.find_rrsigs(owner, rrtype, signer)) {
            const keys = z.find_dnskeys(sig.signer, sig.key_tag, sig.algorithm);
            if (!this.take(Math.max(1, keys.length))) return UNCHECKED;
        }
        const results = z.check_rrset(owner, rrtype, mode, signer);
        const verified = results.filter((r) => r.status === SigStatus.Verified).map((r) => r.rrsig);
        const checked = { results, verified };
        state.checked.set(key, { version, rrset: checked });
        return checked;
    }

    // verified returns the RRSIGs over the (owner, rrtype) RRset of z that
    // signer (any, when undefined) made and that verify.
    verified(z: DNSSecZone, signer: string | undefined, owner: string, rrtype: number): readonly RRSig[] {
        return this.check(z, signer, owner, rrtype, KeyVerifyMode.None).verified;
    }

    // verifies_in reports whether the (owner, rrtype) rrset of z, the zone
    // named zone_name, verifies as a record of owner itself: under an RRSIG
    // whose signer is zone_name (RFC 4035 §5.3.1) and whose Labels field is
    // that of owner. An rrset expanded from a wildcard verifies with a
    // smaller one, but an NSEC or NSEC3 then says nothing about owner. A
    // check that cannot be carried out counts as not verified.
    verifies_in(z: DNSSecZone, zone_name: string, owner: string, rrtype: number): boolean {
        const labels = rrsig_labels(owner);
        return this.verified(z, zone_name, owner, rrtype).some((sig) => sig.labels === labels);
    }

    private state_of(z: DNSSecZone): ZoneState {
        const known = this.zones.get(z);
        if (known) return known;
        const state: ZoneState = { placed: new Set(), version: new Map(), checked: new Map() };
        this.zones.set(z, state);
        return state;
    }
}
