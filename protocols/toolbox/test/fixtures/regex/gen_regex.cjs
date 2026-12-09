// Generates the expectations of the regular expression fixtures.
//
// The patterns are the classic examples of the OWASP regular expression
// denial of service page. The expectations are cross checked with
// safe-regex2 (MIT licence), which reports the patterns whose star height is
// larger than one.

const { writeFileSync } = require("node:fs");
const { join } = require("node:path");

const patterns = [
  { name: "nested-quantifier", pattern: "^(a+)+$", input: `${"a".repeat(24)}!`, starHeight: 2, repetitionNesting: 2, warning: true },
  { name: "ambiguous-alternatives", pattern: "^(a|ab)*$", input: "ab", starHeight: 1, repetitionNesting: 1, warning: true },
  { name: "disjoint-alternatives", pattern: "^(a|b)*$", input: "ab", starHeight: 1, repetitionNesting: 1, warning: false },
  { name: "nullable-repetition", pattern: "^(a?)*$", input: "aaaa", starHeight: 1, repetitionNesting: 2, warning: true },
  { name: "word-and-space", pattern: "^(\\w+\\s?)*$", input: `${"a".repeat(20)}X`, starHeight: 2, repetitionNesting: 2, warning: true },
  { name: "bounded-repetition", pattern: "^(\\d{1,3}\\.){3}\\d{1,3}$", input: "192.168.0.1", starHeight: 0, repetitionNesting: 2, warning: false },
  { name: "email", pattern: "^[^@\\s]+@[^@\\s]+\\.[a-z]{2,}$", input: "user@example.com", starHeight: 1, repetitionNesting: 1, warning: false },
  { name: "named-groups", pattern: "(?<year>\\d{4})-(?<month>\\d{2})", input: "on 2026-12 ok", starHeight: 0, repetitionNesting: 1, warning: false },
  { name: "ipv4", pattern: "^(?:\\d{1,3}\\.){3}\\d{1,3}$", input: "10.0.0.1", starHeight: 0, repetitionNesting: 2, warning: false }
];

let safeRegex = null;
try {
  safeRegex = require("safe-regex2");
} catch {
  console.log("safe-regex2 is not installed, the cross check is skipped.");
}

const expectations = patterns.map((entry) => ({
  ...entry,
  safeRegex: safeRegex ? safeRegex(entry.pattern) : null
}));

writeFileSync(join(__dirname, "patterns.json"), `${JSON.stringify(expectations, null, 2)}\n`);
console.log(`patterns.json written with ${expectations.length} patterns`);
