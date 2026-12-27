// RRSIG record handler. Ports dnsdata-go `dnssec/rrsig.go`.

import { WireBuilder } from '../wire/dns_wire_util';
import { domain_name2wire } from '../wire/dns_wire';
import { parse_uint, read_uint } from '../wire/uint';
import { StringToRRType, RRTypeName } from '../types/dns_type_table';
import { ResourceRecord, ResourceRecordHandler } from '../zone/dns_zone';
import { DNSZonePresentationFormatError } from '../dns_exception';
import { DNSKey } from './dnskey';
import { rrsig_labels } from './dnssec_util';
import { decode_base64, trim_space, without_space } from './presentation';

// Type covered, algorithm, labels, original TTL, expiration, inception, key
// tag, signer and signature, which white space may split, line ends too (RFC
// 4034 §3.2).
const WORD = '([^\\t\\n\\f\\r ]+)';
const NUMBER = '(\\d+)';
const RRSIG_VALUE = new RegExp(
    `^${[WORD, NUMBER, NUMBER, NUMBER, WORD, WORD, NUMBER, WORD, '([\\s\\S]+)'].join('[\\t\\n\\f\\r ]+')}$`);

const MAX_UINT32 = 0xffffffff;
const DATE_LENGTH = 14; // YYYYMMDDhhmmss
const MILLISECONDS_PER_SECOND = 1000;

// date_to_seconds reads a YYYYMMDDhhmmss date (UTC) as Unix seconds, or
// returns null when there is no such date.
function date_to_seconds(ts: string): number | null {
    const iso = ts.replace(/^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)$/, '$1-$2-$3T$4:$5:$6.000Z');
    const at = new Date(iso);
    // Date takes some dates that do not exist, such as February 30, for
    // others.
    if (Number.isNaN(at.getTime()) || at.toISOString() !== iso) return null;
    return at.getTime() / MILLISECONDS_PER_SECOND;
}

export class RRSig extends ResourceRecordHandler {
    readonly type_covered: number;
    readonly algorithm: number;
    // RFC 4034 §3.1.3 wildcard semantics rely on rewriting this field
    // after construction: wildcard-synthesised answers carry a Labels
    // count equal to the closest encloser's label count (i.e. the
    // wildcard owner minus the leading "*."). The signing helper
    // [DNSSecZone.sign_rr] exposes a labelsOverride parameter that
    // performs the override; the field is otherwise written once by
    // the parser / signing constructor.
    labels: number;
    readonly original_ttl: number;
    readonly expire: number;     // Unix timestamp
    readonly inception: number;  // Unix timestamp
    readonly key_tag: number;
    readonly signer: string;
    readonly signature: Uint8Array;

    private _digest_target: Uint8Array | null = null;

    constructor(rr: ResourceRecord | null, value: string);
    constructor(rr: ResourceRecord | null, label: string, ttl: number, type: number,
                inception: number, expire: number, key: DNSKey);
    constructor(rr: ResourceRecord | null, value_or_label: string, ttl?: number, type?: number,
                inception?: number, expire?: number, key?: DNSKey) {
        super(rr);
        if (ttl !== undefined && type !== undefined && key !== undefined) {
            // Construct for signing.
            this.type_covered = type;
            this.algorithm = key.algorithm;
            // RFC 4034 §3.1.3: no root label, no leading wildcard (UF-016;
            // it counted the dots, one too many for "." and "*." owners).
            this.labels = rrsig_labels(value_or_label);
            this.original_ttl = ttl;
            this.expire = expire!;
            this.inception = inception!;
            this.key_tag = key.key_tag;
            this.signer = key.label;
            this.signature = new Uint8Array(0); // set later via set_signature
        } else {
            // Parse from presentation format.
            const m = trim_space(value_or_label).match(RRSIG_VALUE);
            if (!m) throw new DNSZonePresentationFormatError("RRSIG: Presentation format error: " + value_or_label);

            this.type_covered = StringToRRType(m[1]);
            this.algorithm = parse_uint(m[2], 8, 'RRSIG algorithm');
            this.labels = parse_uint(m[3], 8, 'RRSIG labels');
            this.original_ttl = parse_uint(m[4], 32, 'RRSIG original TTL');
            this.expire = RRSig.datetime_str_to_int(m[5]);
            this.inception = RRSig.datetime_str_to_int(m[6]);
            this.key_tag = parse_uint(m[7], 16, 'RRSIG key tag');
            this.signer = m[8];
            const signature = decode_base64(without_space(m[9]));
            if (signature === null) throw new DNSZonePresentationFormatError(`RRSIG signature: "${m[9]}" is not base64`);
            this.signature = signature;
        }
    }

    // datetime_str_to_int accepts both the YYYYMMDDhhmmss (UTC) form of
    // RFC 4034 §3.2 and a bare number of epoch seconds. Returns Unix
    // seconds, always a value the 32-bit field holds: a date outside its
    // range would be signed as one 2^32 seconds away. Throws
    // DNSZonePresentationFormatError for any other text.
    static datetime_str_to_int(ts: string): number {
        const seconds = ts.length === DATE_LENGTH ? date_to_seconds(ts) : read_uint(ts, 32);
        if (seconds === null || seconds < 0 || seconds > MAX_UINT32) {
            throw new DNSZonePresentationFormatError(`RRSIG: date "${ts}" is malformed or out of range`);
        }
        return seconds;
    }

    // RRSIG RDATA wire format (without signature) — used as digest target.
    get_rdata_digest_target(): Uint8Array {
        if (!this._digest_target) {
            const signer_wire = domain_name2wire(this.signer);
            const builder = new WireBuilder();
            builder.append_uint16(this.type_covered);
            builder.append_uint8(this.algorithm);
            builder.append_uint8(this.labels);
            builder.append_uint32(this.original_ttl);
            builder.append_uint32(this.expire);
            builder.append_uint32(this.inception);
            builder.append_uint16(this.key_tag);
            builder.append_bytes(signer_wire);
            this._digest_target = builder.build();
        }
        return this._digest_target;
    }

    // Full RRSIG RDATA wire (with signature), including rdlen prefix.
    get_wire_body(builder: WireBuilder): void {
        const dt = this.get_rdata_digest_target();
        builder.append_uint16(dt.length + this.signature.length);
        builder.append_bytes(dt);
        builder.append_bytes(this.signature);
    }

    get_value_string(): string {
        const sig_b64 = Buffer.from(this.signature).toString('base64');
        return `${RRTypeName(this.type_covered)} ${this.algorithm} ${this.labels} ` +
            `${this.original_ttl} ${this.expire} ${this.inception} ` +
            `${this.key_tag} ${this.signer} ${sig_b64}`;
    }

    clone(): RRSig {
        const c = new RRSig(this._rr, this.source_value);
        return c;
    }
}
