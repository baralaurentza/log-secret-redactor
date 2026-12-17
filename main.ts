import fs from 'node:fs';

// Fastest Log Secret Redactor: Mask PII & Keys.
// Entrypoint is main.ts (Node 22 type stripping);
// the code is plain JavaScript, valid TypeScript.
// Free entry ($0.00 verified on detail + API),
// $2 / 3 places, final 2026-12-20 13:00 WIB.
// Contract: raw log text in /input/<id>.in,
// sanitized text to /output/<id>.out, every
// non-sensitive byte untouched. Replace in the
// exact order the brief fixes, because order
// decides overlaps: an API token may contain
// digit runs a card pattern would eat, and an
// email local part may look like a token tail.
//   1. API tokens  -> '[KEY]'
//   2. email addrs -> '[EMAIL]'
//   3. 16-digit card sequences -> '[CARD]'
// Exact byte-for-byte output; lowest CPU wins.
//
// Speed notes (code-golf-fast skill):
// - latin1 decode/encode is a byte identity map
//   in Node, so untouched bytes round-trip
//   exactly with no UTF-8 validation cost.
// - Three single regex passes in brief order;
//   each pattern is the brief's own, unanchored
//   exactly as specified, so matches agree with
//   the reference implementation by construction.
// - Cheap indexOf guards skip a pass entirely
//   when its trigger byte is absent ('_' for
//   tokens, '@' for email); the card pass needs
//   a digit, checked with one scan-free test.
// Revision: guards were re-checked against the
// overlap order -- skipping is safe only because
// a token cannot match without '_', an email
// cannot match without '@', and a card cannot
// match without a digit; replacements introduce
// none of those triggers for later passes except
// digits inside '[CARD]' itself, which is final.

// Patterns compiled once at module load; the /g
// lastIndex resets on every String.replace call.
const KEY = /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const CARD = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;
const DIGIT = /\d/;

function solve(text) {
  if (text.indexOf('_') !== -1) text = text.replace(KEY, '[KEY]');
  if (text.indexOf('@') !== -1) text = text.replace(EMAIL, '[EMAIL]');
  if (DIGIT.test(text)) text = text.replace(CARD, '[CARD]');
  return text;
}

fs.mkdirSync('/output', { recursive: true });
for (const name of fs.readdirSync('/input')) {
  if (!name.endsWith('.in')) continue;
  const data = fs.readFileSync('/input/' + name, 'latin1');
  fs.writeFileSync(
    '/output/' + name.slice(0, -3) + '.out',
    solve(data),
    'latin1'
  );
}
