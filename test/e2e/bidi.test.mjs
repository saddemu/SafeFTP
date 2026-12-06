// Unit tests for the live-search name display helper (Node strips the types).
import assert from "node:assert/strict";
import { test } from "node:test";
import { showBidi } from "../../web/src/bidi.ts";

test("an RLO inside a name is shown, not applied", () => {
	assert.equal(showBidi("invoice\u202efdp.exe"), "invoice⟨U+202E⟩fdp.exe");
});

test("every bidi control of the server's set is shown", () => {
	assert.equal(
		showBidi(
			"\u200E\u200F\u061C\u202A\u202B\u202C\u202D\u2066\u2067\u2068\u2069",
		),
		"⟨U+200E⟩⟨U+200F⟩⟨U+061C⟩⟨U+202A⟩⟨U+202B⟩⟨U+202C⟩⟨U+202D⟩⟨U+2066⟩⟨U+2067⟩⟨U+2068⟩⟨U+2069⟩",
	);
});

test("plain and right-to-left names are unchanged", () => {
	assert.equal(showBidi("debian.iso"), "debian.iso");
	assert.equal(showBidi("שלום.txt"), "שלום.txt");
	assert.equal(showBidi("a\u2065b\u206ac"), "a\u2065b\u206ac");
});
