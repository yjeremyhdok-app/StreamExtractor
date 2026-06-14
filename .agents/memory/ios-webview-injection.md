---
name: iOS WKWebView JS injection pitfalls
description: Two patterns that silently break stream detection in react-native-webview injected scripts on iOS
---

## 1. Function declarations inside try{} blocks

In `artifacts/stream-native` INJECTED_JS, function declarations (e.g. `function foo() {}`) inside `try { } catch(e) {}` blocks have ambiguous scoping on iOS JavaScriptCore. They may be block-scoped rather than function-scoped, causing ReferenceErrors or parse failures.

**Fix:** Always use `var` function expressions (`var foo = function() {}`) at the IIFE top level, never function declarations inside try blocks.

## 2. EventTarget.prototype.addEventListener override

Overriding `EventTarget.prototype.addEventListener` globally intercepts ALL event listeners including XHR `load` events that power stream detection. Even a correct pass-through wrapper can break XHR on iOS WKWebView.

**Fix:** For webkitneedkey events, use MutationObserver to watch for `<video>` elements and attach listeners directly to each video element — never patch the global EventTarget prototype.

## 3. Both injectedJavaScript AND injectedJavaScriptBeforeContentLoaded

Setting both props to the same INJECTED_JS string is correct and safe — the `window.__streamInterceptorActive` guard ensures the script only runs once (on the `BeforeContentLoaded` pass, which is earlier and catches all XHR/fetch captures).
