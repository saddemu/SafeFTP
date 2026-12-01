// Pressing "/" focuses the search box, unless the user is already typing somewhere.
function isTypingTarget(target: EventTarget | null): boolean {
	if (!(target instanceof HTMLElement)) return false;
	return (
		target instanceof HTMLInputElement ||
		target instanceof HTMLTextAreaElement ||
		target instanceof HTMLSelectElement ||
		target.isContentEditable
	);
}

export function initShortcuts(doc: Document): void {
	doc.addEventListener("keydown", (event) => {
		if (event.key !== "/" || event.isComposing) return;
		if (event.ctrlKey || event.metaKey || event.altKey) return;
		if (isTypingTarget(event.target)) return;
		const q = doc.getElementById("q");
		if (!(q instanceof HTMLInputElement)) return;
		event.preventDefault();
		q.focus();
	});
}
