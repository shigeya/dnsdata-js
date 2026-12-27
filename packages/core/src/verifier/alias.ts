// CNAME / DNAME chasing helpers for the chain walker.
// Ports dnsdata-go `verifier/alias.go`.

import { DNSSecZone, KeyVerifyMode } from '../dnssec/dnssec_zone';
import { StringToRRType } from '../types/dns_type_table';
import { equal_canonical_names } from '../dnssec/dnssec_util';
import { wire2domain_name } from '../wire/dns_wire';
import { ResourceRecord } from '../zone/dns_zone';
import { Verdict } from './verdict';
import { AliasStep, HopOutcome, Result, WildcardInfo } from './result';
import { ReasonCode, bogus_outcome, check_rrset } from './reason';
import { add_zone_sigs } from './sigcheck';
import { type Verifier, normalize_qname } from './verifier';
import { ancestors_of, canon_labels_trim } from './leaf_negative';
import { proven_wildcard } from './wildcard';
import { min_ttl } from './negative_soa';
import { signed_rdata, signed_ttl } from './signed';
import { work_of } from './work';

const TYPE_CNAME = StringToRRType('CNAME');
const TYPE_DNAME = StringToRRType('DNAME');

// alias_target returns the normalised target of rr, a CNAME or DNAME of
// z: the name in the RDATA octets that its RRSIG is checked over, so that
// no other text in the value can lead elsewhere. A value that does not
// encode is returned as it is; its rrset does not verify.
function alias_target(z: DNSSecZone, rr: ResourceRecord): string {
    try {
        const rdata = signed_rdata(z, rr);
        return normalize_qname(rdata.length === 0 ? rr.value : wire2domain_name(rdata));
    } catch {
        return normalize_qname(rr.value);
    }
}

// try_cname looks for a CNAME rrset at qname inside currentZone,
// verifies its signature against currentZone's keys, and packages
// it as an AliasStep hop for validate()'s outer loop to chase.
//
// Returns null when no CNAME is present — the caller then tries
// DNAME or negative-proof handling. A CNAME present but failing
// signature verification returns a hop whose verdict is Bogus.
export function try_cname(v: Verifier, currentZone: DNSSecZone, currentName: string, qname: string,
                          result: Result): HopOutcome | null {
    const rrset = currentZone.find_rrset(qname, TYPE_CNAME);
    if (rrset.length === 0) return null;

    const target = alias_target(currentZone, rrset[0]);
    if (target === '' || target === '.') {
        return bogus_outcome(qname, 'CNAME target is empty', ReasonCode.AliasTargetInvalid);
    }
    const check = check_rrset(v, currentZone, currentName, qname, TYPE_CNAME, KeyVerifyMode.None, result);
    if (!check.ok) {
        add_zone_sigs(v, result, currentName, check.sigs);
        return bogus_outcome(currentName, `RRSIG over ${qname}/CNAME did not verify`, check.code);
    }
    const wc = proven_wildcard(v, currentZone, currentName, qname, TYPE_CNAME, check.sigs, result);
    if (wc.failed) return wc.failed;
    const ttl = signed_ttl(v, min_ttl(rrset), work_of(result).sigs.verified(currentZone,currentName, qname, TYPE_CNAME));
    return alias_hop('cname', qname, target, currentName, ttl, wc.wildcard);
}

// alias_hop is a Secure hop from `from` to `target`, carrying the TTL
// of the alias record and the wildcard it was synthesised from, if any.
// Keys are in the order dnsdata-go serialises AliasStep.
function alias_hop(type: AliasStep['type'], from: string, target: string, zone: string,
                   ttl: number, wildcard: WildcardInfo | undefined): HopOutcome {
    const alias: AliasStep = { type, from, target, zone, ttl, verdict: Verdict.Secure };
    return { verdict: Verdict.Secure, alias: wildcard ? { ...alias, wildcard } : alias };
}

// try_dname looks for a DNAME at any proper ancestor of qname.
// RFC 6672 §3 specifies that a DNAME at OWNER rewrites every name
// BELOW (not equal to) owner under the DNAME's target. Walks
// qname's ancestors longest-first; the first one carrying a DNAME
// wins. The synthesised qname is strict suffix replacement of
// OWNER with TARGET.
export function try_dname(v: Verifier, currentZone: DNSSecZone, currentName: string, qname: string,
                          result: Result): HopOutcome | null {
    for (const anc of ancestors_of(qname)) {
        if (equal_canonical_names(anc, qname)) {
            // DNAME at qname itself does not synthesise (RFC 6672 §3.1).
            continue;
        }
        const rrset = currentZone.find_rrset(anc, TYPE_DNAME);
        if (rrset.length === 0) continue;

        const target = alias_target(currentZone, rrset[0]);
        if (target === '' || target === '.') {
            return bogus_outcome(anc, 'DNAME target is empty', ReasonCode.AliasTargetInvalid);
        }
        const check = check_rrset(v, currentZone, currentName, anc, TYPE_DNAME, KeyVerifyMode.None, result);
        if (!check.ok) {
            add_zone_sigs(v, result, currentName, check.sigs);
            return bogus_outcome(currentName, `RRSIG over ${anc}/DNAME did not verify`, check.code);
        }
        const wc = proven_wildcard(v, currentZone, currentName, anc, TYPE_DNAME, check.sigs, result);
        if (wc.failed) return wc.failed;
        const synth = synthesise_dname_target(qname, anc, target);
        if (synth === '') {
            return bogus_outcome(anc, `DNAME at ${anc} could not synthesise target for ${qname}`,
                ReasonCode.AliasTargetInvalid);
        }
        const ttl = signed_ttl(v, min_ttl(rrset), work_of(result).sigs.verified(currentZone,currentName, anc, TYPE_DNAME));
        return alias_hop('dname', anc, synth, currentName, ttl, wc.wildcard);
    }
    return null;
}

// synthesise_dname_target rewrites qname per RFC 6672 §5.3.1: the
// labels of qname below owner are appended to the DNAME target.
//
// Example:
//
//   qname  = "foo.bar.example.com."
//   owner  = "example.com."
//   target = "elsewhere.net."
//   →        "foo.bar.elsewhere.net."
//
// Returns "" when qname does not strictly fall under owner (mismatch
// at any aligned label, or qname.length <= owner.length); the caller
// treats that as Bogus rather than silent fall-through.
//
// Exported for tests.
export function synthesise_dname_target(qname: string, owner: string, target: string): string {
    const qLabels = canon_labels_trim(qname);
    const oLabels = canon_labels_trim(owner);
    const tLabels = canon_labels_trim(target);
    if (qLabels.length <= oLabels.length) return '';
    for (let i = 0; i < oLabels.length; i++) {
        const ql = qLabels[qLabels.length - oLabels.length + i];
        const ol = oLabels[i];
        if (ql !== ol) return '';
    }
    const prefix = qLabels.slice(0, qLabels.length - oLabels.length);
    return prefix.concat(tLabels).join('.') + '.';
}
