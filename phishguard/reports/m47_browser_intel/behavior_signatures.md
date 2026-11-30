# M47 — Versioned JavaScript Behavior Signatures

Signature set: **`browser-intel-sig-1.0.0`** (37 signatures)
Stored in `advanced_module/browser_intel.py::_SIGNATURES`, sorted by
severity so the 25-signal cap retains the highest-value findings.

Each signature: `(id, category, severity, confidence, regex, detail)`.
Every emitted signal carries `signature`, `signature_set_version`,
`category`, `confidence`, `matches`, `source`, `page_host` in evidence.

## Credential harvesting

| ID | Sev | Conf | Detects |
|---|---|---|---|
| `cred_password_dom_ref` | medium | high | DOM queries targeting password-like fields |
| `cred_submit_handler` | medium | medium | submit-event interception |
| `cred_input_serialise` | high | medium | `JSON.stringify`/`FormData`/`serialize` over form data |
| `cred_autocomplete_strip` | low | low | `autocomplete=off` manipulation |
| `cred_exfil_proximity` (derived) | high | medium | password-ref within ±2000 chars of network API — proximity heuristic, not data-flow proof |

## Form hijacking

| ID | Sev | Conf | Detects |
|---|---|---|---|
| `form_action_overwrite` | high | high | `.action=`/`setAttribute('action')`/`formaction` |
| `form_target_blank_inject` | low | low | dynamic `target=_blank` |
| `form_clone_inject` | medium | medium | `createElement('form')`/`cloneNode`+insert |

## Event listeners

| ID | Sev | Conf | Detects |
|---|---|---|---|
| `evt_clipboard_listeners` | low | medium | copy/paste/cut/clipboard listeners |
| `evt_visibility_blur` | low | low | visibilitychange/blur/focus/pagehide/beforeunload |
| `evt_contextmenu_block` | info | medium | contextmenu suppression |

## Obfuscation

| ID | Sev | Conf | Detects |
|---|---|---|---|
| `obf_eval_blob` | high | high | `eval(atob/unescape/…)` packed shape |
| `obf_jsfuck_density` | high | high | >120 bracket/operator density (JSFuck) |
| `obf_string_array` | medium | medium | `_0x…` hex-identifier clusters (obfuscator.io) |
| `obf_charcode_chain` | medium | medium | chained `fromCharCode`/`\xNN` construction |
| `obf_base64_exec` | medium | medium | base64 blob feeding eval/Function/setTimeout |

## Dynamic injection

| ID | Sev | Conf | Detects |
|---|---|---|---|
| `inj_script_element` | high | high | `createElement('script')` |
| `inj_innerhtml_script` | high | medium | `innerHTML`/`outerHTML` assignment |
| `inj_document_write` | low | low | `document.write(ln)` |
| `inj_src_assignment` | medium | medium | dynamic `.src=` to script-like resource |
| `inj_import_dynamic` | medium | medium | `import()`/`importScripts()` |
| `inj_iframe_inject` | medium | medium | dynamic iframe creation/injection |

## Clipboard abuse

| ID | Sev | Conf | Detects |
|---|---|---|---|
| `clip_read` | medium | high | `navigator.clipboard.read*`/`execCommand('paste')` — crypto-wallet/seed theft pattern |
| `clip_write` | low | low | clipboard write — address-swap hijack indicator |

## Storage access

| ID | Sev | Conf | Detects |
|---|---|---|---|
| `store_cred_keys` | medium | medium | storage access with credential-like keys |
| `store_cookie_write` | low | low | large `document.cookie=` write |
| `store_indexeddb` | low | low | `indexedDB.open` |

## Redirect manipulation

| ID | Sev | Conf | Detects |
|---|---|---|---|
| `redir_location_set` | low | low | `location.href/replace/assign` |
| `redir_top_frame` | medium | medium | `top.location`/`parent.location` frame escape |
| `redir_history_spoof` | low | low | `history.pushState/replaceState` |
| `redir_meta_inject` | medium | medium | meta-element creation (refresh injection) |

## Browser fingerprinting

| ID | Sev | Conf | Detects |
|---|---|---|---|
| `fp_canvas` | medium | high | canvas 2D readback/`toDataURL` |
| `fp_webgl_vendor` | medium | high | `UNMASKED_*_WEBGL`/`getParameter` |
| `fp_device_props` | low | medium | deviceMemory/hardwareConcurrency/userAgentData/plugins |
| `fp_audio` | medium | high | OfflineAudioContext/oscillator |
| `fp_fonts` | low | medium | `measureText`/font metric probing |
| `fp_battery` | medium | high | `getBattery()` |
| `fp_permissions` | low | medium | `permissions.query` |

## Anti-analysis

| ID | Sev | Conf | Detects |
|---|---|---|---|
| `aa_debugger_stmt` | medium | high | `debugger` statements |
| `aa_devtools_detect` | high | high | outer/inner dimension delta, Firebug/devtools tokens |
| `aa_console_timing` | low | low | console calls referencing devtools |

## Derived (non-regex) analyses

- **`cred_exfil_proximity`** — password-reference positions within ±2000
  chars of a network-submission API (`fetch`, XHR, `sendBeacon`, `$.ajax`,
  `axios`, `new Image().src`). Confidence "medium": lexical proximity, not
  data-flow proof.
- **Endpoint extraction** — absolute `http(s)://` literals in JS,
  classified same-origin vs third-party vs page registrable domain;
  external `script src` hosts recorded (never fetched by this detector).

## Versioning policy

Bump `SIGNATURE_SET_VERSION` on any signature add/remove/semantic change;
`detector_version` bumps on logic changes. Both are stamped into every
signal's evidence for forensic reproducibility.
