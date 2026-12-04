// DNS library exceptions
import { CustomError } from 'ts-custom-error';

//

export class DNSZoneException extends CustomError {
    public constructor(message? : string) {
        super(message);
    }
};

export class DNSZonePresentationFormatError extends DNSZoneException {
    public constructor(message? : string) {
        super(message);
    }
};

export class DNSZoneRDataFormatError extends DNSZoneException {
    public constructor(message? : string) {
        super(message);
    }
};

// Invalid arguments to match_opkey_spki (zone/opkey.ts): an empty
// SubjectPublicKeyInfo or an unsupported matching type. A key that does
// not match is not an error. Mirrors dnsdata-go `zone.ErrOPKEYMatch`.
export class OPKEYMatchError extends DNSZoneException {
    public constructor(message? : string) {
        super(message);
    }
};

// A master-file line that Zone.read_string_strict rejected. `line` is
// the 1-based number of the first physical line of the record (a
// parenthesised record may span several); `cause` is the underlying
// DNSZonePresentationFormatError or DNSZoneRDataFormatError, which tells
// the two categories apart. Mirrors dnsdata-go `zone.ParseError`.
export class DNSZoneParseError extends DNSZonePresentationFormatError {
    public readonly line: number;
    public readonly text: string;
    public readonly cause: DNSZonePresentationFormatError | DNSZoneRDataFormatError;
    public constructor(line: number, text: string,
                       cause: DNSZonePresentationFormatError | DNSZoneRDataFormatError) {
        super(`zone line ${line}: ${cause.message}`);
        this.line = line;
        this.text = text;
        this.cause = cause;
    }
};

// A DNSKEY uses a DNSSEC algorithm the library does not implement, so a
// signature made with it cannot be checked. Mirrors dnsdata-go
// `dnssec.ErrUnsupportedAlgorithm`.
export class DNSSecUnsupportedAlgorithmError extends CustomError {
    public constructor(message? : string) {
        super(message);
    }
};

// Wire format errors (RFC 1035 §2.3.4 / §4.1.4): label or name overflow,
// invalid length octets, and truncated input.
export class DNSWireError extends CustomError {
    public constructor(message? : string) {
        super(message);
    }
};

// A backslash escape in a name that RFC 1035 §5.1 does not allow: a
// backslash at the end, or a \DDD that is not three decimal digits or is
// above 255 (UF-014). Mirrors dnsdata-go `wire.ErrBadEscape`.
export class DNSWireBadEscapeError extends DNSWireError {
    public constructor(message? : string) {
        super(message);
    }
};

// RFC 1035 §4.1.4 compression-pointer cycle. Surfaces when a pointer
// chain in parse_domain_name revisits an offset it has already
// traversed, or when the hop cap is exceeded on pathological input.
export class DNSWirePointerLoopError extends DNSWireError {
    public constructor(message? : string) {
        super(message);
    }
};

// RFC 1035 §4.1.4 requires compression pointers to point *earlier* in
// the message. A pointer that points at or past its own position is
// malformed (and a common malicious-input shape).
export class DNSWirePointerForwardError extends DNSWireError {
    public constructor(message? : string) {
        super(message);
    }
};

// parse_message / parse_rr detected a structurally invalid DNS
// message (header truncated, section RR header truncated, RDATA
// length overruns the buffer, unsupported QDCount, etc.).
export class DNSMessageMalformedError extends DNSWireError {
    public constructor(message? : string) {
        super(message);
    }
};

// rdata_to_string saw an RDATA payload whose length / shape does not
// match the per-type encoding (e.g. A rdata length != 4, NSEC3 salt
// runs off the end).
export class DNSRDataDecodeError extends DNSWireError {
    public constructor(message? : string) {
        super(message);
    }
};

// Unknown enum-value errors thrown by the dns_type_table converters.
// Callers can discriminate via `instanceof` instead of message matching
// (RangeError stays in the prototype chain for back-compat with callers
// that look for the broader category).

export class UnknownOpCodeError extends RangeError {
    public readonly value: number | string;
    public constructor(value: number | string, message?: string) {
        super(message ?? `unknown ns_opcode: <${value}>`);
        this.value = value;
        // Set name explicitly so instanceof works after error serialisation.
        this.name = 'UnknownOpCodeError';
    }
}

export class UnknownRCodeError extends RangeError {
    public readonly value: number | string;
    public constructor(value: number | string, message?: string) {
        super(message ?? `unknown ns_rcode: <${value}>`);
        this.value = value;
        this.name = 'UnknownRCodeError';
    }
}

export class UnknownRRTypeError extends RangeError {
    public readonly value: number | string;
    public constructor(value: number | string, message?: string) {
        super(message ?? `unknown ns_type: <${value}>`);
        this.value = value;
        this.name = 'UnknownRRTypeError';
    }
}

export class UnknownRRClassError extends RangeError {
    public readonly value: number | string;
    public constructor(value: number | string, message?: string) {
        super(message ?? `unknown ns_class: <${value}>`);
        this.value = value;
        this.name = 'UnknownRRClassError';
    }
}
