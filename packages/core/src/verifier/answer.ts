// build_answer: the validated RRset carried on Result.answer.
//
// Ports dnsdata-go `verifier/answer.go`. Result stays plain JSON
// (DESIGN.md §4 MUST 10), so the RDATA octets are held as base64 and
// the validity window as RFC 3339 UTC strings — the same text Go's
// encoding/json produces for []byte and time.Time.

import { DNSSecZone } from '../dnssec/dnssec_zone';
import { RRSig } from '../dnssec/rrsig';
import { ResourceRecord } from '../zone/dns_zone';
import { Answer, AnswerRecord } from './result';
import { VerifierError } from './errors';
import { type Verifier, error_message } from './verifier';
import { type SigChecker } from './sig_checks';
import { rfc3339 } from './sigcheck';
import { signed_name, signed_rdata, signed_ttl, signed_value } from './signed';

// build_answer describes the (qname, qtype) RRset of z, the zone named
// zone_name, which has just verified, with every RRSIG over it by
// zone_name that verifies on its own. It holds what those cover: a record
// received twice, in whatever words, is in it once (RFC 4034 §6.3).
export function build_answer(v: Verifier, z: DNSSecZone, zone_name: string, qname: string, qtype: number,
                             checker: SigChecker): Answer {
    const sigs = checker.verified(z, zone_name, qname, qtype);
    const all = z.find_rrset(qname, qtype).map((rr) => answer_record(v, z, rr, sigs));
    const records = all.filter((r, i) => all.findIndex((first) => first.rdata === r.rdata) === i);
    const signatures = sigs.map((sig) => ({
        keyTag: sig.key_tag,
        algorithm: sig.algorithm,
        signer: signed_name(sig.signer),
        labels: sig.labels,
        inception: rfc3339(sig.inception),
        expiration: rfc3339(sig.expire),
    }));
    return { name: qname, type: qtype, records, signatures };
}

// answer_record is rr, a record of z, as sigs cover it.
function answer_record(v: Verifier, z: DNSSecZone, rr: ResourceRecord, sigs: readonly RRSig[]): AnswerRecord {
    let rdata: Uint8Array;
    try {
        rdata = signed_rdata(z, rr);
    } catch (err: unknown) {
        throw new VerifierError(`verifier: answer ${rr.label}: ${error_message(err)}`);
    }
    return {
        name: signed_name(rr.label),
        ttl: signed_ttl(v, rr.ttl, sigs),
        class: rr.rrclass,
        type: rr.type,
        value: signed_value(rr, rdata),
        rdata: Buffer.from(rdata).toString('base64'),
    };
}
