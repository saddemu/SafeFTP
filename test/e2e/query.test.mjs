// Unit tests for the live-search query helpers (Node strips the types).
import assert from "node:assert/strict";
import { test } from "node:test";
import { sentQuery, stillWhatWasSent } from "../../web/src/query.ts";

test("a box value is sent trimmed", () => {
	assert.equal(sentQuery("  deb "), "deb");
});

test("NEL is not trimmed by JavaScript, so the sent value keeps it", () => {
	const box = "\u0085a";
	const sent = sentQuery(box);
	assert.equal(sent, "\u0085a");
	// The server (Go) trims NEL and echoes "a": comparing that echo with
	// the box would wrongly drop the reply.
	assert.notEqual("a", sent);
	assert.equal(stillWhatWasSent(sent, box), true);
});

test("a changed box no longer matches the sent value", () => {
	assert.equal(stillWhatWasSent("deb", "debi"), false);
	assert.equal(stillWhatWasSent("deb", " deb "), true);
});

test("a BOM is kept by the sent value and matches the box", () => {
	const box = "﻿a";
	assert.equal(stillWhatWasSent(sentQuery(box), box), true);
});
