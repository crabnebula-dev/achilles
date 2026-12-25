// Run with `node --test ui/*.test.mjs` (Node 22+, no dependencies).
import { test } from "node:test";
import assert from "node:assert/strict";

import { formatRelativeTime, scanDoneText, showScanDone } from "./scan-status.js";

const FINISHED = "2026-01-01T12:00:00.000Z";
const at = (t, iso) => t.mock.timers.setTime(Date.parse(iso));

test("the finished-scan status ages with the clock", (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.parse(FINISHED) });
  assert.equal(scanDoneText(123, FINISHED), "done: 123 bundles · just now");
  at(t, "2026-01-01T12:05:30.000Z");
  assert.equal(scanDoneText(123, FINISHED), "done: 123 bundles · 5m ago");
  at(t, "2026-01-01T13:00:00.000Z");
  assert.equal(scanDoneText(123, FINISHED), "done: 123 bundles · 1h ago");
  at(t, "2026-01-03T12:00:00.000Z");
  assert.equal(scanDoneText(123, FINISHED), "done: 123 bundles · 2d ago");
});

test("refreshing updates the age until something else writes the status", (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.parse(FINISHED) });
  const el = { textContent: "" };
  const refresh = showScanDone(el, 0, FINISHED);
  assert.equal(el.textContent, "done: 0 bundles · just now");
  at(t, "2026-01-01T12:05:00.000Z");
  refresh();
  assert.equal(el.textContent, "done: 0 bundles · 5m ago");

  // What tauri-shim.js does right after "finished" in the browser build.
  el.textContent = "bad.zip: not a recognised app file";
  at(t, "2026-01-01T12:10:00.000Z");
  refresh();
  assert.equal(el.textContent, "bad.zip: not a recognised app file");
});

test("a missing or unparseable timestamp is passed through", () => {
  assert.equal(formatRelativeTime(null), "");
  assert.equal(formatRelativeTime("not a date"), "not a date");
});
