// Records made or rewritten by hand, and a resolver that answers with
// them, for the specs on what the verifier may use (key_identity,
// answer_signed, denial_expanded).
// Ports the helpers of dnsdata-go `resolver/memory/key_identity_test.go`.

import { DNSKey } from '../../../src/dnssec/dnssec_rr';
import { rrsig_labels } from '../../../src/dnssec/dnssec_util';
import { DNSSecZone } from '../../../src/dnssec/dnssec_zone';
import * as signer from '../../../src/dnssec/signer';
import { Authority } from '../../../src/resolver/memory';
import { ResolverResponse } from '../../../src/resolver/response';
import { RRClassName, RRTypeName } from '../../../src/types/dns_type_table';
import { Resolver } from '../../../src/verifier/resolver';
import { ResourceRecord } from '../../../src/zone/dns_zone';
import { T } from './denial_helpers';
import { expiration, inception } from './helpers';

export const TTL = 3600;

export function record(owner: string, rrtype: string, value: string, rrclass = 'IN'): ResourceRecord {
    return new ResourceRecord(owner, TTL, rrclass, rrtype, value);
}

export function relabel(rr: ResourceRecord, owner: string): ResourceRecord {
    return record(owner, RRTypeName(rr.type), rr.value, RRClassName(rr.rrclass));
}

export const of_type = (records: readonly ResourceRecord[], rrtype: string): ResourceRecord[] =>
    records.filter((rr) => rr.type === T(rrtype));

// signed_by is an RRSIG over rrset by key, naming signer_name.
export function signed_by(key: signer.Key, signer_name: string, rrset: readonly ResourceRecord[]): ResourceRecord {
    const { label, type } = rrset[0];
    const zone = new DNSSecZone();
    for (const rr of rrset) zone.add_rr(relabel(rr, label));
    const signing: DNSKey = key.signing_key(signer_name);
    const sig = zone.sign_rr(label, TTL, type, signing,
        inception.getTime() / 1000, expiration.getTime() / 1000, rrsig_labels(label));
    if (sig === null) throw new Error(`nothing to sign at ${label}`);
    return sig;
}

export type Edit = (records: ResourceRecord[], asked: number) => ResourceRecord[];
// [name, type, edit] rewrites the authority's answer to one question; edit
// also gets how many times the question was asked before.
export type Edits = ReadonlyArray<readonly [string, string, Edit]>;

export class Edited implements Resolver {
    private readonly asked = new Map<string, number>();

    constructor(private readonly auth: Authority, private readonly edits: Edits) {}

    async query(name: string, qtype: number, signal?: AbortSignal): Promise<ResolverResponse> {
        const resp = await this.auth.query(name, qtype, signal);
        const question = `${name}/${qtype}`;
        const asked = this.asked.get(question) ?? 0;
        this.asked.set(question, asked + 1);
        const found = this.edits.find(([n, t]) => n === name && T(t) === qtype);
        return found ? { ...resp, rcode: 0, records: found[2]([...resp.records], asked) } : resp;
    }
}
