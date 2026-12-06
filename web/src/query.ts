// The query a live search sends is the box value trimmed with JavaScript's
// String.prototype.trim. The server trims differently (Go's unicode.IsSpace
// trims U+0085, which JavaScript keeps; JavaScript trims U+FEFF, which Go
// keeps), so the echoed `q` of a reply is not comparable with the box: a
// reply is matched against the value that was sent.
export function sentQuery(boxValue: string): string {
	return boxValue.trim();
}

// True while `sent` is still what the box holds.
export function stillWhatWasSent(sent: string, boxValue: string): boolean {
	return sent === sentQuery(boxValue);
}
