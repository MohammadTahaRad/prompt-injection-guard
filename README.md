# Prompt Injection Guard

A small, dependency-free JavaScript library that scans untrusted text —
web pages, documents, tool output — for common **prompt-injection**
patterns before the text is handed to an LLM.

Built at the crossroads of AI tooling and web security: if your agent
reads the open web, some of that web is trying to give it orders.

## What it detects

- "Ignore previous instructions" style overrides
- Role impersonation (`system:` / `developer:` lines in user content)
- System-prompt exfiltration requests
- Replacement-instruction injection
- Unrestricted-persona jailbreaks
- Raw chat-template markers (`[INST]`, `<|im_start|>`, …)
- Pressure to invoke tools/commands without asking

Each scan returns a 0–100 risk score, a level (`clean` / `low` /
`medium` / `high`), and the matched findings with excerpts.

## Usage

```js
const { scanText } = require("./src/guard.js");

const result = scanText(pageText);
if (result.level === "high") {
  // quarantine, strip, or ask a human before feeding this to a model
}
console.log(result.score, result.findings);
```

Works in Node and in the browser (`window.PromptInjectionGuard`).

## Tests

```sh
node --test tests/guard.test.js
```

## Honest limits

This is a heuristic first line of defence, not a guarantee. A clean
scan means "no known pattern matched", not "this text is safe".
Pair it with instruction hierarchy, tool-use approval, and output
checking for anything that matters.

## Roadmap

- [ ] Persian/Arabic injection patterns
- [ ] Hidden-text detection in HTML (white-on-white, tiny fonts, comments)
- [ ] Base64/encoded payload heuristics
- [ ] CLI: scan a file or URL from the terminal


## Maintenance

This repository is maintained with daily real contributions. Keep the test suite green before committing changes: run `node --test tests/guard.test.js` and fix any failures first.
