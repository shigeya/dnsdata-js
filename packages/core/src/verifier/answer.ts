// build_answer: the validated RRset carried on Result.answer.
//
// Ports dnsdata-go `verifier/answer.go`. Result stays plain JSON
// (DESIGN.md §4 MUST 10), so the RDATA octets are held as base64 and
// the validity window as RFC 3339 UTC strings — the same text Go's
// encoding/json produces for []byte and time.Time.

import { DNSSecZone, KeyVerifyMode } from '../dnssec/dnssec_zone';
import { SigStatus } from '../dnssec/sigcheck';
import { WireBuilder } from '../wire/dns_wire_util';
import { Answer, AnswerRecord, AnswerSignature } from './result';
import { VerifierError } from './errors';
import { error_message } from './verifier';
import { rfc3339 } from './sigcheck';

// Octets of RDLENGTH in front of the RDATA written by get_wire_body.
const RDLENGTH_OCTETS = 2;

// build_answer describes the (qname, qtype) RRset of z, the zone named
// zone_name, which has just verified, with every RRSIG over it by
// zone_name that verifies on its own.
export function build_answer(z: DNSSecZone, zone_name: string, qname: string, qtype: number): Answer {
    const records: AnswerRecord[] = z.find_rrset(qname, qtype).map((rr) => {
        const b = new WireBuilder();
        try {
            rr.get_wire_body(b, z.get_registry());
        } catch (err: unknown) {
            throw new VerifierError(`verifier: answer ${rr.label}: ${error_message(err)}`);
        }
        return {
            name: rr.label,
            ttl: rr.ttl,
            class: rr.rrclass,
            type: rr.type,
            value: rr.value,
            rdata: Buffer.from(b.build().subarray(RDLENGTH_OCTETS)).toString('base64'),
        };
    });
    const signatures: AnswerSignature[] = z.find_rrsigs(qname, qtype, zone_name)
        .filter((sig) => z.check_rrsig(qname, qtype, sig, KeyVerifyMode.None).status === SigStatus.Verified)
        .map((sig) => ({
            keyTag: sig.key_tag,
            algorithm: sig.algorithm,
            signer: sig.signer,
            labels: sig.labels,
            inception: rfc3339(sig.inception),
            expiration: rfc3339(sig.expire),
        }));
    return { name: qname, type: qtype, records, signatures };
}
