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
