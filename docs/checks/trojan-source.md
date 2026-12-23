# trojan-source – Hidden Unicode characters in source code

**Category:** Security · **Severity:** MED (invisible characters LOW) · **Automatic fix:** no

## What the check looks for

Reads source files (`*.py`, `*.js`, `*.ts`, `*.go`, `*.rs`, `*.c`, `*.java`, `*.kt`, `*.rb`, `*.php`, `*.cs`, `*.swift`, `*.sh` and others, tests included; without vendored code) and looks for:

- **text direction control characters** (bidi) U+202A–U+202E and U+2066–U+2069, and the direction marks U+200E (LRM), U+200F (RLM) and U+061C (ALM) on a line without Hebrew or Arabic script – MED;
- **invisible characters** U+200B (zero width space), U+2060 (word joiner), U+FEFF anywhere but at the start of the file and Hangul filler characters (U+115F, U+1160, U+3164, U+FFA0), and the joiners ZWNJ/ZWJ (U+200C, U+200D) right next to an ASCII letter, digit or `_` (`admin\u200c`) – LOW.

It also looks in comments and in lines over 1000 characters, because that is exactly where the attack hides. Joiners between emoji or Persian letters and direction marks in Hebrew or Arabic text are not reported – that is where they belong. Markdown and other texts are not read. One finding per file and rule, with the first line and the number of occurrences.

## Why it matters

The Trojan Source attack (CVE-2021-42574) reorders how code is displayed using bidi characters: in the editor and in review the line looks like a comment or a harmless condition, but the compiler reads it differently. Invisible characters create two identifiers that look the same, or a string that never matches the expected value.

## Steps

1. Open the line in an editor that shows control characters (VS Code does it by itself, `cat -A`, `git diff` with `core.pager = less -U`).
2. Delete the character. If the code needs right-to-left text, put it in a string as an escape (`"‮"`), not literally.
3. If the character comes from someone else's contribution, treat the change as suspicious and review all of it.
