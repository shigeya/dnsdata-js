// Fixtures for the specs on what one validation computes at most
// (nsec3_hash_limit, sig_check_limit), and on answers that differ from one
// query to the next (separate_answers).

import * as signer from '../../../src/dnssec/signer';
import { CutDiscovery } from '../../../src/verifier/cut';
import { VerifierBogusError } from '../../../src/verifier/errors';
import { ReasonCode, result_error } from '../../../src/verifier/reason';
import { Result } from '../../../src/verifier/result';
import { Verdict } from '../../../src/verifier/verdict';
import { Verifier, VerifierOptions } from '../../../src/verifier/verifier';
import { ResourceRecord } from '../../../src/zone/dns_zone';
import { Hierarchy, buildHierarchy, expiration, inception, leafText, newAuthority, now, readZone } from './helpers';
import { Edit, Edited, Edits, of_type, record } from './record_helpers';

// The largest number of signature checks of one validation.
export const MAX_SIG_CHECKS = 3000;

// The octets of a P-256 signature, and where s starts.
const SIGNATURE_OCTETS = 64;
const S_OFFSET = 32;

export const prepending = (extra: ResourceRecord[]): Edit => (records) => [...extra, ...records];
export const appending = (extra: ResourceRecord[]): Edit => (records) => [...records, ...extra];
export const replacing = (records: ResourceRecord[]): Edit => () => records;

// The leaf zone of dnsdata-go, which has two names more: which NSEC or
// NSEC3 covers a name depends on all of them, and so do the counts.
const goLeafText = `${leafText}toroot CNAME .\ndn DNAME .\n`;

// build_go_hierarchy is buildHierarchy with that leaf zone and the records
// of extra in it.
export function build_go_hierarchy(nsec3?: signer.NSEC3Options, extra = ''): Hierarchy {
    const h = buildHierarchy(nsec3);
    const leafUnsigned = readZone(goLeafText + extra);
    const leaf = signer.sign_zone(leafUnsigned, 'example.test.', h.leafKeys, { inception, expiration, nsec3 });
    return { ...h, leaf, leafUnsigned };
}

// limit_verifier is a Verifier for h with the edits, and opts besides.
export function limit_verifier(h: Hierarchy, edits: Edits, cutDiscovery: CutDiscovery,
                               opts: Partial<VerifierOptions> = {}): Verifier {
    return new Verifier({
        resolver: new Edited(newAuthority(h, h.leaf), edits),
        trustAnchors: signer.root_anchors(h.rootKSK), now: () => now, zoneHandlers: true, cutDiscovery, ...opts,
    });
}

// longest_name is a name of the most labels below branch in example.test.
export function longest_name(branch: string): string {
    const labels = Math.floor((255 - '\x07example\x04test\x00'.length - `${branch}.`.length) / '\x01a'.length);
    return `${'a.'.repeat(labels)}${branch}.example.test.`;
}

// unsigned_nsec3s returns n NSEC3 records of zone without RRSIGs, each with
// a salt of its own, so that every name tested against them costs n hashes.
export function unsigned_nsec3s(zone: string, n: number): ResourceRecord[] {
    const next = '0'.repeat(32);
    return Array.from({ length: n }, (_, i) =>
        record(`${String(i).padStart(32, '0')}.${zone}`, 'NSEC3', `1 0 0 ${i.toString(16).padStart(8, '0')} ${next} A`));
}

// bad_signature is a signature that verifies nothing, the i-th of many.
function bad_signature(i: number): string {
    const signature = Buffer.alloc(SIGNATURE_OCTETS);
    signature[0] = 1;
    signature[S_OFFSET] = 1;
    signature.writeUInt32BE(i, 4);
    return signature.toString('base64');
}

// with_bad_sigs returns an edit that puts n RRSIGs before the answer's
// records: copies of its first one over type covered, each with a signature
// of its own that does not verify.
export function with_bad_sigs(covered: string, n: number): Edit {
    return (records) => {
        const rr = of_type(records, 'RRSIG').find((sig) => sig.value.startsWith(`${covered} `));
        if (!rr) throw new Error(`no RRSIG over ${covered} to copy`);
        const fields = rr.value.split(' ').slice(0, -1).join(' ');
        const bad = Array.from({ length: n }, (_, i) =>
            new ResourceRecord(rr.label, rr.ttl, 'IN', 'RRSIG', `${fields} ${bad_signature(i)}`));
        return [...bad, ...records];
    };
}

// expect_beyond_limit checks that res reports the limit on signature
// checks, and nothing but the failure.
export function expect_beyond_limit(res: Result): void {
    expect([res.verdict, res.reasonCode]).toEqual([Verdict.Bogus, ReasonCode.SigCheckLimit]);
    expect(res.bogusReason).toBe(`more than ${MAX_SIG_CHECKS} signature checks`);
    expect(res.bogusAt).toBeTruthy();
    expect(result_error(res)).toBeInstanceOf(VerifierBogusError);
    const { answer, negativeSoa, negativeReason, wildcard, insecureAt, insecureReason } = res;
    expect({ answer, negativeSoa, negativeReason, wildcard, insecureAt, insecureReason }).toEqual({});
}
