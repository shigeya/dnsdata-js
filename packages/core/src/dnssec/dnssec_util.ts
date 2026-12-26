// DNSSEC canonical-name helpers
//
// Ported from dnsdata-go `dnssec/canon.go` (Go → TS feedback channel,
// tracked as UPSTREAM_FEEDBACK.md UP-004 in the Go repo and
// shigeya/dnsdata-js#8 here).
//
// RFC 4034 §6.1 fixes "canonical DNS name order": labels are compared
// right-to-left, case-folded to lower case, and a shorter ordered-prefix
// sorts lower than its extension. The RFC leaves the choice of trailing
// dot up to implementations, so we strip it as decoration: "com." and
// "com" compare equal, and both "" and "." represent the root.

import { compare_canonical_names as zone_compare_canonical_names } from '../zone/canonical';
import { split_labels, trim_final_dot } from '../wire/escape';

// CompareCanonicalNames returns -1 / 0 / 1 when a sorts before, equal
// to, or after b in canonical-name order.
//
// Examples (RFC 4034 §6.1):
//
//   example       < a.example
//   a.example     < yljkjljk.a.example
//   yljkjljk.a.example < Z.a.example     (case-folded the same)
//   Z.a.example   < zABC.a.EXAMPLE
//   zABC.a.EXAMPLE < z.example
//   z.example     < \001.z.example
//   \001.z.example < *.z.example
//   *.z.example   < \200.z.example
//
// It delegates to the zone module's compare_canonical_names, which
// Zone.records_canonical also uses (mirrors dnsdata-go UP-012).
export function compare_canonical_names(a: string, b: string): number {
    return zone_compare_canonical_names(a, b);
}

// equal_canonical_names is the allocation-free fast path for the
// "matching denial" case in NSEC lookups, where the question is purely
// "is owner == qname after case folding and trailing-dot stripping?".
export function equal_canonical_names(a: string, b: string): boolean {
    const sa = strip_trailing_dot(a).toLowerCase();
    const sb = strip_trailing_dot(b).toLowerCase();
    return sa === sb;
}

// label_count counts labels in name, excluding the root label. Both
// "example.com." and "example.com" return 2; "." returns 0. Used by
// wildcard handling (RFC 4034 §3.1.3) and ancestor walks.
export function label_count(name: string): number {
    return canon_labels(name).length;
}

// last_n_labels returns the right-most n labels of name as a
// fully-qualified domain name (with trailing dot). Returns "." if n is
// zero or larger than the label count of name.
export function last_n_labels(name: string, n: number): string {
    const labels = canon_labels(name);
    if (n <= 0 || n > labels.length) return '.';
    return labels.slice(labels.length - n).join('.') + '.';
}

// rrsig_labels is the Labels field of an RRSIG made at owner itself (RFC
// 4034 §3.1.3): its label count, without a leading asterisk label.
export function rrsig_labels(owner: string): number {
    const labels = label_count(owner);
    return owner === '*' || owner.startsWith('*.') ? labels - 1 : labels;
}

// wildcard_at returns the wildcard name directly below ce: "*." for the
// root.
export function wildcard_at(ce: string): string {
    return ce === '.' ? '*.' : '*.' + ce;
}

// signer_contains reports whether an RRSIG with the given Signer's Name
// and Labels field may authenticate the RRset at name, judged from the
// names alone: name is at or below the signer (RFC 4035 §5.3.1), labels
// is at most name's label count (§5.3.1), and the owner rebuilt from it
// (§5.3.2) is a strict subdomain of the signer, or equal to both the
// signer and name (draft-zhang-dnssec-wildcard-validation-03 §4.1). With
// name at or below the signer, that last condition is labels >= the
// signer's label count, or, for a signer whose left-most label is an
// asterisk, name equal to the signer with labels one less (that draft's
// Appendix B).
//
// It does not decide that the signer is the zone authoritative for name;
// the caller's choice of keys does. Ports dnsdata-go `signerContains`.
export function signer_contains(name: string, signer: string, labels: number): boolean {
    const owner = canon_labels(name);
    const apex = canon_labels(signer);
    const below = owner.length - apex.length;
    if (labels > owner.length || below < 0) return false;
    if (!apex.every((label, i) => label === owner[below + i])) return false;
    if (labels >= apex.length) return true;
    return below === 0 && labels === apex.length - 1 && apex[0] === '*';
}

// canon_labels lower-cases name and splits it into its labels, left-most
// first, at the dots that are not escaped (split_labels, UF-014). An
// empty name or bare "." returns an empty array.
function canon_labels(name: string): string[] {
    return split_labels(name.toLowerCase());
}

// strip_trailing_dot drops a final dot that is not escaped (UF-014).
function strip_trailing_dot(s: string): string {
    return trim_final_dot(s);
}
