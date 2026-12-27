// Reading the presentation form of the records a chain is made of, with the
// same result as dnsdata-go and dnsdata-rs. String.prototype.trim and \s know
// other white space, and Buffer.from skips or cuts off what it does not know
// instead of refusing it.

// The white space of Unicode (Go's unicode.IsSpace), as the content of a
// character class.
const WHITE_SPACE = '\\t\\n\\v\\f\\r \\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000';
const IS_SPACE = new RegExp(`^[${WHITE_SPACE}]$`);
const SPACES = new RegExp(`[${WHITE_SPACE}]+`);

// The value of a DS or DNSKEY: three numbers, then the digest or the key,
// which white space may split, line ends too (RFC 4034 §5.3 and §2.2).
export const THREE_NUMBERS_AND_TEXT = /^(\d+)[\t\n\f\r ]+(\d+)[\t\n\f\r ]+(\d+)[\t\n\f\r ]+([\s\S]+)$/;

// trim_space returns s without the white space around it.
export function trim_space(s: string): string {
    let start = 0;
    let end = s.length;
    while (start < end && IS_SPACE.test(s[start])) start++;
    while (end > start && IS_SPACE.test(s[end - 1])) end--;
    return s.slice(start, end);
}

// split_fields returns the parts of s between white space.
export function split_fields(s: string): string[] {
    const trimmed = trim_space(s);
    return trimmed === '' ? [] : trimmed.split(SPACES);
}

// without_space returns s without the spaces, tabs and line ends that the text
// of a digest, key or signature may be split by.
export function without_space(s: string): string {
    return s.replace(/[ \t\r\n]+/g, '');
}

// decode_hex returns the octets of s, or null when s is not hexadecimal.
export function decode_hex(s: string): Uint8Array | null {
    if (s.length % 2 !== 0 || !/^[0-9A-Fa-f]*$/.test(s)) return null;
    return new Uint8Array(Buffer.from(s, 'hex'));
}

// decode_base64 returns the octets of s, or null when s is not base64 with
// its padding (RFC 4648 §4).
export function decode_base64(s: string): Uint8Array | null {
    if (s.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) return null;
    return new Uint8Array(Buffer.from(s, 'base64'));
}
