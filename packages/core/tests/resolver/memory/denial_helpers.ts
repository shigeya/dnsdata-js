// Fixtures for the specs on what a denial record proves
// (wildcard_proof, denial_proof, denial_opt_out, denial_expanded).
// Ports the helpers of dnsdata-go `resolver/memory/wildcard_proof_test.go`
// and `denial_proof_test.go`.

import * as signer from '../../../src/dnssec/signer';
import { Authority, Option, new_authority, with_zone } from '../../../src/resolver/memory';
import { ResolverResponse } from '../../../src/resolver/response';
import { RRTypeName, StringToRRType } from '../../../src/types/dns_type_table';
import { CutDiscovery } from '../../../src/verifier/cut';
import { Resolver } from '../../../src/verifier/resolver';
import { Result } from '../../../src/verifier/result';
import { Verdict } from '../../../src/verifier/verdict';
import { Verifier } from '../../../src/verifier/verifier';
import { ResourceRecord, Zone } from '../../../src/zone/dns_zone';
import { expiration, fixedKey, inception, now, readZone } from './helpers';

export const T = (name: string): number => StringToRRType(name);
export const MODES: readonly CutDiscovery[] = ['label', 'signer'];

export interface DenialKind {
    readonly name: string;
    readonly nsec3?: signer.NSEC3Options;
    readonly optOut: boolean;
}

export const NSEC_KIND: DenialKind = { name: 'nsec', optOut: false };
export const NSEC3_KIND: DenialKind = { name: 'nsec3', nsec3: {}, optOut: false };
export const OPT_OUT_KIND: DenialKind = { name: 'nsec3 opt-out', nsec3: { optOut: true }, optOut: true };
export const DENIAL_KINDS: readonly DenialKind[] = [NSEC_KIND, NSEC3_KIND, OPT_OUT_KIND];

// SignedTest is a signed hierarchy; tld is its test. zone (or the zone a
// spec takes records from).
export interface SignedTest {
    readonly auth: Authority;
    readonly tld: Zone;
    readonly rootKSK: signer.Key;
}

function is_sig_over(rr: ResourceRecord, type_prefix: string): boolean {
    return rr.type === T('RRSIG') && rr.value.startsWith(type_prefix);
}

// relabelled returns the zone's rrtype RRset at owner and its RRSIGs, of
// which there must be want_sigs, with their owner name replaced by
// as_name.
export function relabelled(w: SignedTest, owner: string, rrtype: string, as_name: string, want_sigs = 1):
{ rrset: ResourceRecord[]; sigs: ResourceRecord[] } {
    const at = [...w.tld.all_records()].filter((rr) => rr.label === owner);
    const copy = (rr: ResourceRecord): ResourceRecord =>
        new ResourceRecord(as_name, rr.ttl, 'IN', RRTypeName(rr.type), rr.value);
    const rrset = at.filter((rr) => rr.type === T(rrtype)).map(copy);
    const sigs = at.filter((rr) => is_sig_over(rr, `${rrtype} `)).map(copy);
    if (rrset.length === 0 || sigs.length !== want_sigs) {
        throw new Error(`${owner} ${rrtype}: ${rrset.length} records, ${sigs.length} RRSIGs, want some and ${want_sigs}`);
    }
    return { rrset, sigs };
}

// denials returns every NSEC / NSEC3 of the zone with its RRSIGs.
export function denials(w: SignedTest): ResourceRecord[] {
    return [...w.tld.all_records()].filter((rr) =>
        rr.type === T('NSEC') || rr.type === T('NSEC3') || is_sig_over(rr, 'NSEC'));
}

// Script is the answer to one (qname, qtype); with dsRecords, those
// records answer every DS query below test. too.
export interface Script {
    readonly qname: string;
    readonly qtype: string;
    readonly records: readonly ResourceRecord[];
    readonly dsRecords?: readonly ResourceRecord[];
}

// Scripted answers as its Script says, and as the authority otherwise.
export class Scripted implements Resolver {
    constructor(private readonly auth: Authority, private readonly script: Script) {}

    async query(name: string, qtype: number, signal?: AbortSignal): Promise<ResolverResponse> {
        const resp = await this.auth.query(name, qtype, signal);
        const { qname, qtype: scripted, records, dsRecords } = this.script;
        if (name === qname && qtype === T(scripted)) return { ...resp, rcode: 0, records: [...records] };
        if (dsRecords && qtype === T('DS') && name !== 'test.') return { ...resp, rcode: 0, records: [...dsRecords] };
        return resp;
    }
}

export function validate(w: SignedTest, resolver: Resolver, mode: CutDiscovery, qname: string, qtype: string,
                         clock: Date = now): Promise<Result> {
    return new Verifier({
        resolver, trustAnchors: signer.root_anchors(w.rootKSK), now: () => clock,
        zoneHandlers: true, cutDiscovery: mode,
    }).validate(qname, T(qtype));
}

// run_script validates the question of script against it.
export function run_script(w: SignedTest, mode: CutDiscovery, script: Script): Promise<Result> {
    return validate(w, new Scripted(w.auth, script), mode, script.qname, script.qtype);
}

// outcome is a verdict and, for Insecure and Bogus, the reason code and
// the name it was decided at.
export function outcome(res: Result): string {
    if (res.verdict === Verdict.Insecure) return `insecure ${res.reasonCode} ${res.insecureAt}`;
    if (res.verdict === Verdict.Bogus) return `bogus ${res.reasonCode} ${res.bogusAt}`;
    return res.verdict;
}

// REJECTED matches the outcome of an answer that proves nothing: neither
// a proven answer nor an insecure delegation.
export const REJECTED = /^(indeterminate$|bogus )/;

// The zones of build_denial_zones have every shape a denial depends on:
// signed and unsigned delegations, also below an empty non-terminal, a
// DNAME, wildcards, and names that do not exist.
const DENIAL_TLD_ZONE = `$ORIGIN test.
$TTL 3600
@ SOA ns.test. hostmaster.test. 1 7200 3600 1209600 300
@ NS ns.test.
ns A 192.0.2.1
www A 192.0.2.10
www MX 10 mail.test.
x.ent A 192.0.2.3
*.w A 192.0.2.99
www.w A 192.0.2.11
www.w MX 10 mail.test.
u.w NS ns.u.test.
*.wc CNAME www.child.test.
s.*.we A 192.0.2.12
d DNAME child.test.
u NS ns.u.test.
ns.u A 192.0.2.60
v.vent NS ns.u.test.
al CNAME www.child.test.
an CNAME nope.child.test.
au CNAME www.u.test.
ad CNAME www.d.test.
child NS ns.child.test.
ns.child A 192.0.2.50
s.deep NS ns.child.test.
`;

const DENIAL_CHILD_ZONE = `$TTL 3600
@ SOA ns.child.test. hostmaster.child.test. 1 7200 3600 1209600 300
@ NS ns.child.test.
@ A 192.0.2.51
www A 192.0.2.52
sub NS ns.u.test.
`;

// build_denial_zones signs the root, test., and its signed children
// child.test. and s.deep.test., all with the same kind of denial.
export function build_denial_zones(kind: DenialKind): SignedTest {
    const opts = { inception, expiration, nsec3: kind.nsec3 };
    const rootKSK = fixedKey('.', 'root-ksk', signer.FlagsKSK);
    const tldKSK = fixedKey('test.', 'test-ksk', signer.FlagsKSK);
    const children = ['child.test.', 's.deep.test.'].map((apex) => ({
        apex, key: fixedKey(apex, `denial-${apex}`, signer.FlagsKSK),
    }));
    const ds_records = children.map((c) => `${c.apex} 3600 DS ${c.key.ds(signer.DigestSHA256)}\n`).join('');
    const child_zones: Option[] = children.map((c) => with_zone(c.apex,
        signer.sign_zone(readZone(`$ORIGIN ${c.apex}\n${DENIAL_CHILD_ZONE}`), c.apex, [c.key], opts)));
    const root = readZone(`. 86400 SOA a.root.test. hostmaster.root.test. 1 1800 900 604800 86400
. 86400 NS a.root.test.
unsigned. 86400 NS ns.test.
test. 86400 NS ns.test.
test. 86400 DS ${tldKSK.ds(signer.DigestSHA256)}
`);
    const tld = signer.sign_zone(readZone(DENIAL_TLD_ZONE + ds_records), 'test.', [tldKSK], opts);
    const auth = new_authority(
        with_zone('.', signer.sign_zone(root, '.', [rootKSK], opts)), with_zone('test.', tld), ...child_zones);
    return { auth, tld, rootKSK };
}
