// Bidi controls that can reorder a name from inside its <bdi> isolate (LRM,
// RLM, ALM, embeddings and overrides U+202A-U+202E, isolates U+2066-U+2069):
// the same set as the server's web.ShowBidi (L-02).
const BIDI_CONTROLS = /[\u200E\u200F\u061C\u202A-\u202E\u2066-\u2069]/g;

// showBidi makes those controls visible as "⟨U+202E⟩", so
// "invoice\u202Efdp.exe" cannot pass for "invoiceexe.pdf". For displayed
// text only: hrefs keep the real name.
export function showBidi(text: string): string {
	return text.replace(BIDI_CONTROLS, (c) => {
		const hex = (c.codePointAt(0) ?? 0).toString(16).toUpperCase();
		return `⟨U+${hex.padStart(4, "0")}⟩`;
	});
}
