// Status-bar text helpers shared by main.js and its tests. Kept free of DOM and
// Tauri globals so `node --test ui/*.test.mjs` can import them directly.

export function formatRelativeTime(iso) {
  if (!iso) return "";
  const then = Date.parse(iso);
  if (Number.isNaN(then)) return iso;
  const delta = Math.max(0, (Date.now() - then) / 1000);
  if (delta < 60) return "just now";
  if (delta < 3600) return `${Math.floor(delta / 60)}m ago`;
  if (delta < 86_400) return `${Math.floor(delta / 3600)}h ago`;
  return `${Math.floor(delta / 86_400)}d ago`;
}

export function scanDoneText(count, finishedAtIso) {
  return `done: ${count} bundles · ${formatRelativeTime(finishedAtIso)}`;
}

/**
 * Show a finished scan in `el` and return a function that updates its age. The
 * update stops applying once anything else has written to `el`: the browser
 * build's shim puts its own summary or error there without going through main.js.
 */
export function showScanDone(el, count, finishedAtIso) {
  let shown = scanDoneText(count, finishedAtIso);
  el.textContent = shown;
  return () => {
    if (el.textContent !== shown) return;
    const next = scanDoneText(count, finishedAtIso);
    if (next !== shown) el.textContent = shown = next;
  };
}
