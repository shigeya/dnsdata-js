// The time that the validity windows of RRSIGs are checked against.

const MILLISECONDS_PER_SECOND = 1000;

// unix_seconds returns the time of now in whole seconds, as the times of an
// RRSIG are. Throws a TypeError when now does not return a valid Date: no
// window can be checked then.
export function unix_seconds(now: () => Date): number {
    const milliseconds = now().getTime();
    if (!Number.isFinite(milliseconds)) throw new TypeError('now() returned an invalid Date');
    return Math.floor(milliseconds / MILLISECONDS_PER_SECOND);
}

// serial_sub returns a - b, two times in seconds, in the serial number
// arithmetic of RFC 1982, in which the 32-bit times of an RRSIG are compared
// (RFC 4034 §3.1.5): b is before the times up to 2^31 - 1 seconds after it,
// also where the 32 bits start again at 0, in 2106 (dnsdata-go UF-070). Of
// two times 2^31 seconds apart, which have no order, a counts as the one
// before.
export function serial_sub(a: number, b: number): number {
    return (a - b) | 0; // modulo 2^32, as a signed number
}
