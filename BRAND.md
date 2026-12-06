# ProtocolDev Brand and UX System

ProtocolDev is one suite of protocol workbenches. Each workbench should feel native to its protocol while sharing the same calm, precise visual language and interaction patterns.

## Brand idea

**A field guide for protocols:** make complex flows understandable, observable, and safe to explore. The interface should feel like a well-made developer instrument: clear hierarchy, quiet surfaces, direct controls, readable traces, and honest status.

Poppy Lab is the first expression of this system. Carry its mineral canvas, forest ink, restrained Poppy signal, and IBM Plex Sans typography across the suite. Do not copy protocol-specific illustrations or flow diagrams where they do not fit.

## Shared tokens

Use the CSS custom properties in [`packages/brand/tokens.css`](packages/brand/tokens.css) as the source of truth. Import [`packages/brand/workbench.css`](packages/brand/workbench.css) into bundled app stylesheets; it imports the tokens and provides the shared sticky platform header, wordmark, workbench label, and navigation to the live protocol catalog. Keep protocol-specific controls in a separate row or workspace navigation. Map local semantic names to the shared values. The static WebAuthn Worker copies these files into its asset directory during build and dev startup. Avoid introducing a separate shell palette or typeface.

| Role | Token | Value |
| --- | --- | --- |
| Canvas | `--pd-canvas` | `#f2f4f0` |
| Surface | `--pd-surface` | `#fffefa` |
| Main text | `--pd-ink` | `#202923` |
| Secondary text | `--pd-muted` | `#56635a` |
| Border | `--pd-border` | `#d5ddd6` |
| Primary action | `--pd-accent` | `#b53f35` |
| Action hover | `--pd-accent-strong` | `#94342d` |
| Success | `--pd-success` | `#28533c` |
| Warning | `--pd-warning` | `#a66a13` |
| Error | `--pd-danger` | `#a63832` |

IBM Plex Sans is the interface typeface. Use the shared monospace stack only for endpoints, identifiers, code, and protocol payloads. The shared font files are self-hosted and licensed under OFL in `packages/brand/fonts/`.

## Hero Silk

The landing page and workbenches share the renderer at [`packages/brand/silk.js`](packages/brand/silk.js). Give the decorative canvas `class="pd-silk-canvas"`, `aria-hidden="true"`, and `data-pd-silk="hero"` for the landing page or `data-pd-silk="workbench"` for a protocol page. Add `pd-workbench-page` to the workbench body so the silk stays behind the introduction. Keep protocol forms, traces, and results on readable surfaces. The `pd-silk-panel` class gives a task entry panel the landing page’s glass, border, and shadow treatment.

The renderer respects reduced motion, pauses off-screen workbench canvases, and leaves a static palette when WebGL is unavailable. Each workbench bundles or serves the shared script from its own origin.

## UX rules

- Put the protocol task first. Use task names such as **Inspect**, **Validate**, **Build**, and **Simulate** only when those actions actually exist in that workbench.
- Use the shared ProtocolDev wordmark and a clear protocol name in the shell. The wordmark links to the platform home, and a visible directory link opens the searchable index with direct filters for each standard. Keep protocol-specific identity in the content and diagrams, not in a competing logo or new shell palette.
- Use the same ProtocolDev wordmark, workbench name, and catalog link in each workbench header. Link Protocols to the searchable standards index and keep protocol-specific navigation below the platform header.
- Prefer open layouts, clear grouping, and a small number of strong surfaces over nested cards, decorative gradients, or dashboard chrome.
- Keep body text at 16px or larger where space allows. Dense metadata may be smaller, but never use tiny text for instructions, labels, or primary actions.
- Make primary actions, secondary actions, disabled states, validation findings, and success/warning/error states behave and read consistently.
- Keep JSON, JWT, traces, and machine data inspectable. Progressive disclosure should hide secondary detail without hiding the primary result or next step.
- Use visible keyboard focus, semantic controls, accessible contrast, mobile layouts, and `prefers-reduced-motion`. Motion should explain a state change and never delay a result.
- Protocol flows may differ. Keep their required roles, artifacts, validation rules, and terminology accurate rather than forcing them into a generic simulator.

## Before a protocol ships

The release review must confirm that the workspace imports the shared tokens, uses the ProtocolDev shell conventions, and passes the checks in [`RELEASES.md`](RELEASES.md). A protocol-specific accent is acceptable only for data visualization or protocol semantics; it must not replace the shared application identity.
