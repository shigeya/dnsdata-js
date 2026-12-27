// Turns a DNS response message into a [ResolverResponse]. The auth,
// DoH and DoT clients share it. Ports dnsdata-go
// `resolver/internal/message`.

import { parse_message, RawRR } from '../wire/dns_message';
import { rdata_to_string } from '../wire/rdata_decoder';
import { ResourceRecord, new_resource_record_with_rdata, ns_class, ns_type } from '../zone/dns_zone';
import { RRClassName, RRTypeName } from '../types/dns_type_table';
import { ResolverResponse } from './response';

// The step of to_response that failed.
export type ResponseStep = 'truncated' | 'parse' | 'rdata decode' | 'construct record';

// Makes the error a client throws for a failed step.
export type ResponseErrorFactory = (step: ResponseStep, message: string) => Error;

// is_truncated reports whether the TC flag of the DNS header of raw is
// set.
export function is_truncated(raw: Uint8Array): boolean {
    return raw.length >= 4 && (raw[2] & 0x02) !== 0;
}

// to_response parses raw and returns its answer and authority records
// in presentation form, with the AD bit and RCODE of its header. The
// authority section carries the NSEC / NSEC3 proofs a verifier needs
// (RFC 4035 §3.1.3); the additional section (glue, EDNS OPT) is
// ignored. Failures throw the error fail makes, so each client keeps its
// own error class.
//
// A response with the TC flag set is an error whatever it carries:
// records may be missing from it, and a verifier cannot tell a missing
// signature or proof from one that does not exist (RFC 2181 §9).
export function to_response(raw: Uint8Array, fail: ResponseErrorFactory): ResolverResponse {
    if (is_truncated(raw)) throw fail('truncated', 'the TC flag is set');
    let msg;
    try {
        msg = parse_message(raw);
    } catch (err) {
        throw fail('parse', error_message(err));
    }
    const records = [...msg.answer, ...msg.authority].map((rr) => to_record(msg.raw, rr, fail));
    return { records, ad: msg.header.ad(), rcode: msg.header.rcode() };
}

function to_record(raw: Uint8Array, rr: RawRR, fail: ResponseErrorFactory): ResourceRecord {
    let value: string;
    try {
        value = rdata_to_string(raw, rr.type, rr.rdata, rr.rdataStart);
    } catch (err) {
        throw fail('rdata decode', error_message(err));
    }
    // The RDATA octets ride along so the record encodes for signature
    // checks even when no handler is registered for its type.
    try {
        return new_resource_record_with_rdata(rr.name, rr.ttl, RRClassName(rr.class as ns_class),
            RRTypeName(rr.type as ns_type), value, rr.rdata);
    } catch (err) {
        throw fail('construct record', error_message(err));
    }
}

function error_message(err: unknown): string {
    return err instanceof Error ? err.message : String(err);
}
