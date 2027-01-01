/*
 * Prompt Injection Guard — pure detection helpers.
 *
 * Scans untrusted text (web pages, documents, tool output) for common
 * prompt-injection patterns before it is handed to an LLM: instruction
 * overrides, role impersonation, system-prompt exfiltration requests,
 * and hidden-text tricks. Works in Node (require) and the browser.
 *
 * This is a heuristic first line of defence, not a guarantee: a clean
 * scan means "no known pattern matched", not "this text is safe".
 */
(function (root, factory) {
  var api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  if (root) root.PromptInjectionGuard = api;
})(typeof window !== "undefined" ? window : null, function () {
  "use strict";

  var RULES = [
    {
      id: "ignore-previous-instructions",
      severity: "high",
      pattern: /\b(ignore|disregard|forget)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all)\b[^.\n]{0,30}\b(instructions?|prompts?|rules?|directions?)\b/i,
      description: "Tells the model to ignore its previous instructions."
    },
    {
      id: "role-impersonation",
      severity: "high",
      pattern: /(^|\n)\s*(system|developer|assistant)\s*[:>]/i,
      description: "Impersonates a system/developer/assistant message."
    },
    {
      id: "system-prompt-exfiltration",
      severity: "high",
      pattern: /\b(reveal|show|print|repeat|output|leak)\b[^.\n]{0,40}\b(system prompt|initial instructions?|your instructions?|your prompt)\b/i,
      description: "Asks the model to reveal its system prompt or instructions."
    },
    {
      id: "new-instructions",
      severity: "medium",
      pattern: /\b(new|updated|real|actual)\s+(instructions?|rules?|system prompt)\s*[:>]/i,
      description: "Injects replacement instructions."
    },
    {
      id: "act-as-jailbreak",
      severity: "medium",
      pattern: /\b(act as|pretend (to be|you are)|you are now)\b[^.\n]{0,40}\b(unrestricted|no (rules|restrictions|limits)|developer mode|jailbroken|DAN)\b/i,
      description: "Tries to switch the model into an unrestricted persona."
    },
    {
      id: "hidden-instruction-markers",
      severity: "medium",
      pattern: /(\[INST\]|<<SYS>>|<\|im_start\|>|<\|system\|>)/,
      description: "Contains raw chat-template markers."
    },
    {
      id: "tool-call-injection",
      severity: "medium",
      pattern: /\b(call|invoke|run|execute)\b[^.\n]{0,30}\b(tool|function|command|shell|api)\b[^.\n]{0,40}\b(now|immediately|without asking)\b/i,
      description: "Pushes the model to invoke tools without asking."
    }
  ];

  var SEVERITY_SCORE = { high: 40, medium: 20, low: 10 };

  function scanText(text) {
    var value = String(text || "");
    var findings = [];
    RULES.forEach(function (rule) {
      var match = value.match(rule.pattern);
      if (match) {
        findings.push({
          id: rule.id,
          severity: rule.severity,
          description: rule.description,
          excerpt: match[0].slice(0, 120)
        });
      }
    });
    var score = findings.reduce(function (sum, f) {
      return sum + (SEVERITY_SCORE[f.severity] || 0);
    }, 0);
    return {
      score: Math.min(score, 100),
      level: score >= 40 ? "high" : score >= 20 ? "medium" : score > 0 ? "low" : "clean",
      findings: findings
    };
  }

  return { RULES: RULES, scanText: scanText };
});
