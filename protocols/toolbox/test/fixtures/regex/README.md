# Regular expression fixtures

`patterns.json` holds the classic examples of the
[OWASP regular expression denial of service page](https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS)
together with the expectations of the analyzer:

| Field | Meaning |
| --- | --- |
| `pattern` | The regular expression. |
| `input` | The text that the pattern is matched against. |
| `starHeight` | The nesting of the unbounded quantifiers of the pattern. |
| `repetitionNesting` | The nesting of all the quantifiers of the pattern. |
| `warning` | Whether the analyzer reports a risk for the pattern. |
| `safeRegex` | The verdict of `safe-regex2` (MIT licence). |

The patterns cover the exponential backtracking through nested quantifiers
(`^(a+)+$`), the ambiguous alternatives of a repetition (`^(a|ab)*$`), the
disjoint alternatives that are harmless (`^(a|b)*$`), a repetition that can
match the empty string (`^(a?)*$`), a bounded repetition, and the patterns
that developers use every day.

`safe-regex2` reports the patterns whose repetition nesting is larger than
one as unsafe. The test suite compares that verdict with the nesting that the
analyzer computes, so a change in the analyzer cannot pass unnoticed.

## Regenerating the fixture

```sh
npm install safe-regex2@5.1.2
node gen_regex.cjs
```

The script writes the patterns and the expectations into `patterns.json`.

## Expected results

| Pattern | Expected result |
| --- | --- |
| `^(a+)+$` | A warning for the nested quantifiers, a star height of 2, and a search that runs into the step budget. |
| `^(a|ab)*$` | A warning for the ambiguous alternatives of the repetition; the star height stays at 1. |
| `^(a\|b)*$` | No warning; the alternatives cannot match the same text. |
| `^(a?)*$` | A warning because the repeated group can match the empty string. |
| `^(\d{1,3}\.){3}\d{1,3}$` | No warning; the bounded repetition cannot split the text in an exponential number of ways. |
