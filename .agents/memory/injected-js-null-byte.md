---
name: Injected JS null byte bug
description: '\x00' and '\u0000' inside JS template literals cause WebKit SyntaxError, silently killing the entire injected script
---

In `artifacts/stream-native`, INJECTED_JS is a JavaScript template literal. Escape sequences like `'\x00'` and `'\u0000'` are processed by JavaScript at build/parse time into actual null bytes (0x00) in the string value. When that string is injected into WKWebView as JavaScript source code, WebKit's parser encounters a null byte inside a string literal and throws a SyntaxError — the entire script fails to execute, including the very first `post({type:'ping'})` call.

**Why:** Template literals process all standard escape sequences eagerly. The resulting injected code contains raw 0x00 bytes which are rejected at parse time by JavaScriptCore.

**How to apply:** Any time you need a null character inside INJECTED_JS string literals, use `String.fromCharCode(0)` instead of `'\x00'` or `'\u0000'`. The function call generates the null char at runtime inside WebView, never embedding it in source.

Diagnostic: add `post({type:'ping'})` as first line of INJECTED_JS; if it never fires, the script is failing at parse time.
