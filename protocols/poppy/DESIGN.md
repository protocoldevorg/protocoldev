---
name: Poppy Lab
description: A calm, precise workbench for seeing what websites expose to agents.
colors:
  paper: "#f2f4f0"
  surface: "#fffefa"
  forest-ink: "#202923"
  muted-olive: "#56635a"
  quiet-border: "#d5ddd6"
  poppy-red: "#b53f35"
  poppy-red-deep: "#94342d"
  forest-green: "#28533c"
  success-wash: "#eef5ee"
  caution-amber: "#e9a32e"
typography:
  display:
    fontFamily: "IBM Plex Sans, system-ui, sans-serif"
    fontSize: "clamp(2.25rem, 4.2vw, 3.2rem)"
    fontWeight: 600
    lineHeight: 1.08
    letterSpacing: "-0.035em"
  display-compact:
    fontFamily: "IBM Plex Sans, system-ui, sans-serif"
    fontSize: "clamp(2.1rem, 9vw, 2.55rem)"
    fontWeight: 600
    lineHeight: 1.08
    letterSpacing: "-0.035em"
  body:
    fontFamily: "IBM Plex Sans, system-ui, sans-serif"
    fontSize: "16px"
    fontWeight: 400
    lineHeight: 1.5
  compact:
    fontFamily: "IBM Plex Sans, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.4
  title:
    fontFamily: "IBM Plex Sans, system-ui, sans-serif"
    fontSize: "15px"
    fontWeight: 600
    lineHeight: 1.4
  label:
    fontFamily: "IBM Plex Sans, system-ui, sans-serif"
    fontSize: "13px"
    fontWeight: 600
    lineHeight: 1.4
  metadata:
    fontFamily: "IBM Plex Sans, system-ui, sans-serif"
    fontSize: "11px"
    fontWeight: 400
    lineHeight: 1.4
  micro:
    fontFamily: "IBM Plex Sans, system-ui, sans-serif"
    fontSize: "10px"
    fontWeight: 600
    lineHeight: 1.3
  code:
    fontFamily: "SFMono-Regular, Consolas, Liberation Mono, monospace"
    fontSize: "12px"
    fontWeight: 400
    lineHeight: 1.5
rounded:
  control: "6px"
  search: "9px"
  surface: "15px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "16px"
  lg: "24px"
  xl: "32px"
components:
  button-primary:
    backgroundColor: "{colors.poppy-red}"
    textColor: "{colors.surface}"
    rounded: "{rounded.control}"
    padding: "0 20px"
    height: "48px"
    typography: "{typography.label}"
  button-primary-hover:
    backgroundColor: "{colors.poppy-red-deep}"
  input-url:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.forest-ink}"
    rounded: "{rounded.search}"
    padding: "0 5px"
    height: "48px"
    typography: "{typography.body}"
  navigation-active:
    backgroundColor: "{colors.forest-ink}"
    textColor: "{colors.surface}"
    height: "68px"
  developer-entry:
    backgroundColor: "{colors.paper}"
    textColor: "{colors.forest-ink}"
    rounded: "0px"
    padding: "16px 4px"
  protocol-route:
    backgroundColor: "{colors.paper}"
    textColor: "{colors.forest-ink}"
    padding: "19px 0"
---

# Design System: Poppy Lab

## Overview

**Creative North Star: "The Protocol Field Guide"**

Poppy Lab makes a web protocol legible. The interface should feel like a precise instrument for following a site's discovery, sign-in, and capability trail: calm enough for careful reading, direct enough for quick checks, and unmistakably a developer tool.

The visual identity pairs a mineral paper canvas and forest ink with a small, deliberate Poppy-red signal. IBM Plex Sans carries both the utility and the editorial headline; monospace is reserved for endpoints and protocol data. The connected discovery route is the signature: it turns the protocol sequence into a compact, scannable map rather than another generic dashboard card.

**Key Characteristics:**
- Mineral paper, forest ink, and a restrained red action color.
- A self-hosted IBM Plex Sans family, with monospace for machine-readable values.
- Flat, open layouts with a connected protocol route as the defining motif.

## Colors

The palette is quiet and low-chroma; red is reserved for the main action and the route's points of attention.

### Primary
- **Poppy Signal:** The primary action, focus treatment, active route nodes, and small interactive accents.
- **Poppy Deep:** The pressed or hovered primary action.

### Secondary
- **Forest Green:** Successful discovery and authenticated states.
- **Caution Amber:** Waiting or caution states.

### Neutral
- **Mineral Paper:** The page canvas.
- **Warm White:** Search and working surfaces.
- **Forest Ink:** Primary text and the navigation header.
- **Muted Olive:** Supporting labels and secondary information.
- **Quiet Border:** Dividers and low-emphasis outlines.
- **Success Wash:** The subtle background for successful discovery summaries.

**The Signal Rarity Rule.** Keep the primary red concentrated on actions, focus, and the protocol route. It should not become a general-purpose decoration.

## Typography

**Display Font:** IBM Plex Sans (with system sans-serif fallback)<br>
**Body Font:** IBM Plex Sans (with system sans-serif fallback)<br>
**Label/Mono Font:** SFMono-Regular, Consolas, Liberation Mono, monospace for protocol values

**Character:** IBM Plex Sans gives the lab a technical voice without the generic geometric look of a default SaaS interface. Its variable weight axis keeps navigation, labels, and headings related while still making their hierarchy distinct.

### Hierarchy
- **Display** (600, responsive 36–51px, 1.08): The centered workspace title.
- **Compact Display** (600, responsive 34–41px, 1.08): The same title scale at narrow viewports.
- **Headline** (600, 16px, 1.4): The strongest title inside a working panel.
- **Title** (600, 15px, 1.4): Developer actions and compact section labels.
- **Body** (400, 16px, 1.5): Instructions and the main form input; keep prose to a readable measure.
- **Compact** (400, 14px, 1.4): Supporting descriptions on narrow screens and secondary explanatory text.
- **Label** (550–700, 13px, 1.4): Navigation, controls, and secondary action labels.
- **Metadata** (400, 11px, 1.4): Dense trace timestamps and protocol details; keep short and nonessential.
- **Micro** (600, 10px, 1.3): Sparse trace status labels only; never use for instructions or primary actions.
- **Code** (400, 12px, 1.5): Endpoints, identifiers, and protocol payloads.

**The One Sans Rule.** Use IBM Plex Sans for the interface; use monospace only when the content itself is machine-readable.

## Layout

The shell uses a compact sticky navigation and a centered workspace. The header and footer cap at 1500px; the main surface caps at 1440px and uses 32px desktop gutters, reducing to 18px on small screens. The playground centers the URL search first, then places the discovery, sign-in, and capabilities route below it. Developer entry points follow as a simple two-column list that stacks on mobile.

The utility workspaces can be denser than the landing state, but keep the main action and result easy to scan. At tablet widths, sticky trace panels return to normal document flow. On narrow screens the protocol route changes from horizontal to vertical, preserving the sequence without squeezing endpoint labels.

## Elevation & Depth

Depth is mostly tonal and structural: open space, quiet borders, and surface changes do the work. The URL search receives one low, diffuse shadow to distinguish it as the primary entry point. Avoid stacked card shadows; focus rings and hover movement are state feedback, not permanent elevation.

**The Flat-By-Default Rule.** Keep surfaces flat at rest; reserve shadow for the URL search and use state changes for interaction feedback.

## Shapes

Controls use gently rounded corners (6–9px); larger work surfaces use a restrained radius (15px). The protocol route uses circular nodes joined by a fine line, giving the sequence a distinct shape without turning it into a decorative illustration. Borders stay thin and low contrast.

## Components

Components are direct and familiar. The visual personality comes from the palette, type, and route motif rather than bespoke control shapes.

### Buttons
- **Shape:** Compact rounded rectangle (6px).
- **Primary:** Poppy red, white label, 48px height, and 20px horizontal padding.
- **Hover / Focus:** Deepen the red on hover; use a clearly visible red outline for keyboard focus. Respect reduced-motion preferences.
- **Disabled:** Neutral surface and muted text communicate that the URL field needs a value.
- **Secondary / Ghost:** Quiet text actions and transparent navigation remain low-emphasis until hover or selection.

### Cards / Containers
- **Corner Style:** Working panels use a restrained 15px radius; the two developer paths stay as open rows rather than nested cards.
- **Background:** Warm white surfaces sit on the mineral paper canvas.
- **Shadow Strategy:** Flat by default; see Elevation & Depth.
- **Border:** Quiet border where a surface needs an edge.
- **Internal Padding:** Use the 16–24px rhythm in working panels; avoid adding a card where spacing already separates content.

### Inputs / Fields
- **Style:** White search surface with a quiet border, 9px radius, and generous 48px control height.
- **Focus:** Poppy-red border with a soft outer ring.
- **Error / Disabled:** Preserve readable text and explicit state feedback; disabled discovery uses a neutral button treatment.

### Navigation
- **Style:** Forest header with a text-only Poppy Lab wordmark and right-aligned destinations.
- **Default / Hover / Active:** Secondary labels brighten on hover; the active destination uses white text and a thin red underline.
- **Mobile:** Keep the three workspaces and documentation link usable without horizontal overflow.

### Protocol Route

The three-step route is the signature component: fine connected line, red outlined nodes, compact titles, and monospace endpoint or capability labels. It previews what the inspection will check before the user submits a URL; on mobile it becomes a vertical path.

## Do's and Don'ts

### Do:
- **Do** put the target URL at the center of the playground's first view.
- **Do** show discovery, sign-in, and capabilities as a clear protocol sequence.
- **Do** use the self-hosted font files and the variable weight axis for real hierarchy.
- **Do** keep success, warning, and error states distinct in tone and text as well as color.
- **Do** honor visible keyboard focus and reduced-motion preferences.

### Don't:
- **Don't** add a second decorative logo beside the Poppy Lab wordmark.
- **Don't** turn every section into a nested card or status-chip cluster.
- **Don't** use gradients, decorative illustrations, or extra accent colors to fill empty space.
- **Don't** animate protocol payloads or delay access to results.
