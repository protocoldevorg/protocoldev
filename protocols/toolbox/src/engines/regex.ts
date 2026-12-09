/**
 * Analyzer for regular expressions.
 *
 * The engine parses the pattern with `regexpp`, reports the structural risks
 * of a catastrophic backtracking (the star height, the nested quantifiers, the
 * ambiguous alternatives, and the quantified bodies that match the empty
 * string), and simulates the backtracking search of the engine with a step
 * budget. The simulation shows how many steps the search needs before it
 * gives up, which is the behaviour that makes a regular expression unusable
 * on untrusted input.
 *
 * The native `RegExp` is only used when the simulation shows that the search
 * terminates quickly, so that a pathological pattern cannot freeze the page.
 */

import { RegExpParser } from "@eslint-community/regexpp";
import type { AST } from "@eslint-community/regexpp";
import { getCapturingGroupNumber, toCharSet } from "regexp-ast-analysis";
import type { CharSet } from "refa";
import { finding, InspectionError, type Finding, type InspectionResult } from "./common";

const DEFAULT_BUDGET = 200_000;
const MAX_INPUT = 100_000;
const TRACE_LIMIT = 40;
const MAX_DEPTH = 4_000;

/** The flags of the regular expression in the shape that the analysis needs. */
interface RegexFlags {
  ignoreCase?: boolean;
  multiline?: boolean;
  dotAll?: boolean;
  unicode?: boolean;
  unicodeSets?: boolean;
}

export interface RegexInput {
  /** The pattern of the regular expression. */
  pattern: string;
  /** The flags of the regular expression. */
  flags?: string;
  /** The text that the pattern is matched against. */
  input: string;
  /** The step budget of the backtracking simulation. */
  budget?: number;
}

interface CharacterInstruction {
  op: "char";
  node: AST.Character | AST.CharacterClass | AST.CharacterSet;
}

type Instruction =
  | CharacterInstruction
  | { op: "split"; first: number; second: number }
  | { op: "jump"; target: number }
  | { op: "save"; slot: number }
  | { op: "assert"; kind: "start" | "end" }
  | { op: "match" };

interface Program {
  instructions: Instruction[];
  slots: number;
  unsupported?: string;
}

interface TraceStep {
  step: number;
  instruction: number;
  position: number;
  depth: number;
  character?: string;
}

function childElements(node: AST.Node): AST.Node[] {
  switch (node.type) {
    case "Pattern":
      return node.alternatives.flatMap((alternative) => alternative.elements);
    case "Alternative":
      return node.elements;
    case "Group":
    case "CapturingGroup":
      return node.alternatives.flatMap((alternative) => alternative.elements);
    case "Quantifier":
      return [node.element];
    case "CharacterClass":
      return node.elements as unknown as AST.Node[];
    case "CharacterClassRange":
      return [node.min, node.max];
    case "Assertion":
      return "alternatives" in node
        ? node.alternatives.flatMap((alternative) => alternative.elements)
        : [];
    default:
      return [];
  }
}

/**
 * Returns the maximum nesting of the unbounded quantifiers of the pattern.
 *
 * This is the star height of the pattern: every repetition inside another
 * repetition lets the engine split the same text in more than one way.
 */
export function starHeight(node: AST.Node): number {
  let height = 0;
  for (const child of childElements(node)) {
    const nested = starHeight(child);
    const unbounded = child.type === "Quantifier" && child.max === Infinity;
    height = Math.max(height, nested + (unbounded ? 1 : 0));
  }
  return height;
}

/** Returns the maximum nesting of all the quantifiers of the pattern. */
export function repetitionNesting(node: AST.Node): number {
  let height = 0;
  for (const child of childElements(node)) {
    const nested = repetitionNesting(child);
    height = Math.max(height, nested + (child.type === "Quantifier" ? 1 : 0));
  }
  return height;
}

/** Collects every quantifier of the pattern with its path. */
function collectQuantifiers(node: AST.Node, path: string[] = []): Array<{ node: AST.Quantifier; path: string }> {
  const quantifiers: Array<{ node: AST.Quantifier; path: string }> = [];
  if (node.type === "Quantifier") {
    quantifiers.push({ node, path: path.join("") || "the pattern" });
  }
  for (const child of childElements(node)) {
    quantifiers.push(...collectQuantifiers(child, [...path, describeNode(child)]));
  }
  return quantifiers;
}

function describeNode(node: AST.Node): string {
  switch (node.type) {
    case "Character":
      return String.fromCodePoint(node.value);
    case "CharacterClass":
      return "[…]";
    case "CharacterSet":
      return node.kind === "any" ? "." : "\\W";
    case "Quantifier":
      return `${describeNode(node.element)}${node.min === 0 ? "*" : node.min === 1 ? "+" : `{${node.min}}`}`;
    case "Group":
      return "(?:…)";
    case "CapturingGroup":
      return "(…)";
    case "Assertion":
      return node.kind === "lookahead" ? "(?=…)" : node.kind === "lookbehind" ? "(?<=…)" : node.kind;
    case "Backreference":
      return "\\k";
    case "CharacterClassRange":
      return `${node.min.value}-${node.max.value}`;
    default:
      return node.type;
  }
}

/** Returns the character set of a node, if the analysis can compute it. */
function characterSet(node: AST.Node, flags: RegexFlags): CharSet | undefined {
  try {
    if (node.type === "Character") return toCharSet(node, flags);
    if (node.type === "CharacterSet") {
      // The unicode property escapes of the strings are not supported by the
      // character set conversion.
      if ("strings" in node && node.strings) return undefined;
      return toCharSet(node as unknown as Parameters<typeof toCharSet>[0], flags);
    }
    if (node.type === "CharacterClass") {
      // The character classes of the unicode sets mode can hold strings.
      if (node.unicodeSets) return undefined;
      const set = toCharSet(node.elements as unknown as Parameters<typeof toCharSet>[0], flags);
      return node.negate ? set.negate() : set;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

/** Returns the characters that can start a match of the node, if any. */
function firstCharacters(node: AST.Node, flags: RegexFlags): CharSet | undefined {
  switch (node.type) {
    case "Character":
    case "CharacterClass":
    case "CharacterSet":
      return characterSet(node, flags);
    case "Group":
    case "CapturingGroup": {
      const first = node.alternatives[0];
      return first ? firstCharacters(first, flags) : undefined;
    }
    case "Alternative": {
      const first = node.elements[0];
      return first ? firstCharacters(first, flags) : undefined;
    }
    case "Quantifier":
      return node.min > 0 ? firstCharacters(node.element, flags) : undefined;
    default:
      return undefined;
  }
}

/** Reports whether two sets of characters overlap. */
function overlaps(left: CharSet | undefined, right: CharSet | undefined): boolean {
  if (!left || !right) return false;
  try {
    return !left.intersect(right).isEmpty;
  } catch {
    return false;
  }
}

/** Checks whether the node can match the empty string. */
function isNullable(node: AST.Node): boolean {
  switch (node.type) {
    case "Character":
    case "CharacterClass":
    case "CharacterSet":
    case "Backreference":
      return false;
    case "Assertion":
      return true;
    case "CharacterClassRange":
      return false;
    case "Alternative":
      return node.elements.every((element) => isNullable(element));
    case "Quantifier":
      return node.min === 0 || isNullable(node.element);
    case "Group":
    case "CapturingGroup":
      return node.alternatives.some((alternative) => alternative.elements.every((element) => isNullable(element)));
    default:
      return true;
  }
}

/** Compiles the pattern into the instructions of the backtracking simulator. */
export function compile(pattern: AST.Pattern): Program {
  const instructions: Instruction[] = [];
  let slots = 1;
  let unsupported: string | undefined;

  const emit = (instruction: Instruction): number => {
    instructions.push(instruction);
    return instructions.length - 1;
  };

  const compileAlternatives = (alternatives: AST.Alternative[]): void => {
    alternatives.forEach((alternative, index) => {
      if (index < alternatives.length - 1) {
        const split = emit({ op: "split", first: 0, second: 0 });
        const bodyStart = instructions.length;
        compileAlternative(alternative);
        const jump = emit({ op: "jump", target: 0 });
        const nextStart = instructions.length;
        instructions[split] = { op: "split", first: bodyStart, second: nextStart };
        instructions[jump] = { op: "jump", target: nextStart };
      } else {
        compileAlternative(alternative);
      }
    });
  };

  const compileAlternative = (alternative: AST.Alternative): void => {
    for (const element of alternative.elements) compileElement(element);
  };

  const compileElement = (element: AST.Element): void => {
    switch (element.type) {
      case "Character":
      case "CharacterClass":
      case "CharacterSet":
        emit({ op: "char", node: element });
        return;
      case "Quantifier": {
        const body = element.element;
        for (let index = 0; index < element.min; index += 1) compileElement(body);
        if (element.max === Infinity) {
          const split = emit({ op: "split", first: 0, second: 0 });
          const bodyStart = instructions.length;
          compileElement(body);
          emit({ op: "jump", target: split });
          const end = instructions.length;
          instructions[split] = { op: "split", first: element.greedy ? bodyStart : end, second: element.greedy ? end : bodyStart };
          return;
        }
        // The optional repetitions of a bounded quantifier are compiled as a
        // chain of splits, so that the engine can leave the repetition after
        // every repetition.
        const optional = element.max - element.min;
        const splits: number[] = [];
        const bodyStarts: number[] = [];
        const jumps: number[] = [];
        for (let index = 0; index < optional; index += 1) {
          splits.push(emit({ op: "split", first: 0, second: 0 }));
          bodyStarts.push(instructions.length);
          compileElement(body);
          if (index < optional - 1) jumps.push(emit({ op: "jump", target: 0 }));
        }
        const end = instructions.length;
        for (let index = 0; index < optional; index += 1) {
          const continueAt = index < optional - 1 ? splits[index + 1] : end;
          instructions[splits[index]] = {
            op: "split",
            first: element.greedy ? bodyStarts[index] : continueAt,
            second: element.greedy ? continueAt : bodyStarts[index]
          };
          if (index < optional - 1) instructions[jumps[index]] = { op: "jump", target: splits[index + 1] };
        }
        return;
      }
      case "Group":
        compileAlternatives(element.alternatives);
        return;
      case "CapturingGroup": {
        const number = getCapturingGroupNumber(element);
        while (slots <= number) slots += 1;
        emit({ op: "save", slot: number * 2 });
        compileAlternatives(element.alternatives);
        emit({ op: "save", slot: number * 2 + 1 });
        return;
      }
      case "Assertion": {
        if (element.kind === "start" || element.kind === "end") {
          emit({ op: "assert", kind: element.kind });
          return;
        }
        unsupported = unsupported ?? (element.kind === "word" ? "word boundaries are not simulated" : "lookarounds are not simulated");
        return;
      }
      case "Backreference":
        unsupported = unsupported ?? "backreferences are not simulated";
        return;
      default:
        unsupported = unsupported ?? `${element.type} is not simulated`;
    }
  };

  compileAlternatives(pattern.alternatives);
  emit({ op: "match" });
  return { instructions, slots, unsupported };
}

interface SimulationResult {
  steps: number;
  maxDepth: number;
  matched: boolean;
  exhausted: boolean;
  depthExceeded: boolean;
  captures: Array<string | undefined>;
  trace: TraceStep[];
}

/** Runs the backtracking search with a step budget. */
export function simulate(program: Program, input: string, budget: number, ignoreCase: boolean): SimulationResult {
  const captures: Array<string | undefined> = new Array(program.slots * 2).fill(undefined);
  const trace: TraceStep[] = [];
  let steps = 0;
  let maxDepth = 0;
  let exhausted = false;
  let depthExceeded = false;

  const matchChar = (instruction: CharacterInstruction, character: string, ignoreCase: boolean): boolean => {
    const node = instruction.node;
    if (node.type === "Character") {
      const expected = String.fromCodePoint(node.value);
      return ignoreCase ? expected.toLowerCase() === character.toLowerCase() : expected === character;
    }
    const set = characterSet(node, { ignoreCase, unicode: false, unicodeSets: false });
    if (!set) return false;
    try {
      // The character sets of refa work with the code points of the text.
      return set.has(character.codePointAt(0) ?? 0);
    } catch {
      return false;
    }
  };

  const run = (pc: number, position: number, depth: number): boolean => {
    if (exhausted) return false;
    steps += 1;
    if (steps > budget) {
      exhausted = true;
      return false;
    }
    if (depth > maxDepth) maxDepth = depth;
    if (trace.length < TRACE_LIMIT) {
      const instruction = program.instructions[pc];
      trace.push({
        step: steps,
        instruction: pc,
        position,
        depth,
        ...(instruction?.op === "char" && position < input.length ? { character: input[position] } : {})
      });
    }
    // The depth guard keeps the simulation from running out of stack space.
    if (depth > MAX_DEPTH) {
      depthExceeded = true;
      return false;
    }
    const instruction = program.instructions[pc];
    if (!instruction) {
      exhausted = true;
      return false;
    }
    switch (instruction.op) {
      case "char": {
        if (position >= input.length) return false;
        if (!matchChar(instruction, input[position], ignoreCase)) return false;
        return run(pc + 1, position + 1, depth + 1);
      }
      case "split":
        return (
          run(instruction.first, position, depth + 1) || run(instruction.second, position, depth + 1)
        );
      case "jump":
        return run(instruction.target, position, depth + 1);
      case "save": {
        const previous = captures[instruction.slot];
        captures[instruction.slot] = String(position);
        if (run(pc + 1, position, depth + 1)) return true;
        captures[instruction.slot] = previous;
        return false;
      }
      case "assert": {
        if (instruction.kind === "start" && position !== 0) return false;
        if (instruction.kind === "end" && position !== input.length) return false;
        return run(pc + 1, position, depth + 1);
      }
      case "match":
        return true;
      default:
        return false;
    }
  };

  // Like the native engine, the search starts at every position of the text.
  let matched = false;
  let start = 0;
  for (; start <= input.length && !exhausted; start += 1) {
    captures.fill(undefined);
    if (run(0, start, 0)) {
      matched = true;
      break;
    }
  }
  const groups: Array<string | undefined> = [];
  for (let group = 1; group * 2 + 1 < captures.length; group += 1) {
    const from = captures[group * 2];
    const to = captures[group * 2 + 1];
    groups.push(from !== undefined && to !== undefined ? input.slice(Number(from), Number(to)) : undefined);
  }
  return { steps, maxDepth, matched, exhausted, depthExceeded, captures: groups, trace };
}

export async function inspectRegex(input: RegexInput): Promise<InspectionResult> {
  const pattern = input.pattern ?? "";
  const flags = (input.flags ?? "").replace(/[^dgimsuvy]/gu, "");
  const text = input.input ?? "";
  if (!pattern) throw new InspectionError("Paste a regular expression pattern.");
  if (text.length > MAX_INPUT) throw new InspectionError("The test string is larger than the 100,000 character limit.");
  const budget = Math.max(1_000, Math.min(5_000_000, Number(input.budget) || DEFAULT_BUDGET));

  const regexFlags: RegexFlags = {
    ignoreCase: flags.includes("i"),
    multiline: flags.includes("m"),
    dotAll: flags.includes("s"),
    unicode: flags.includes("u"),
    unicodeSets: flags.includes("v")
  };
  const parser = new RegExpParser();
  let ast: AST.Pattern;
  try {
    ast = parser.parsePattern(pattern, 0, pattern.length, {
      unicode: flags.includes("u"),
      unicodeSets: flags.includes("v")
    });
  } catch (cause) {
    throw new InspectionError(
      `The pattern could not be parsed: ${cause instanceof Error ? cause.message : "the syntax is invalid."}`
    );
  }

  const findings: Finding[] = [];
  const height = starHeight(ast);
  const nesting = repetitionNesting(ast);
  const quantifiers = collectQuantifiers(ast);

  const risks: Array<{ severity: "warning" | "info"; title: string; detail: string; source?: string }> = [];

  if (height > 1) {
    risks.push({
      severity: "warning",
      title: `The pattern nests ${height} quantifiers`,
      detail:
        "A repetition inside a repetition lets the engine try every way to split the text between the two repetitions, so the number of steps grows exponentially with the length of the input."
    });
  }

  for (const quantifier of quantifiers) {
    const body = quantifier.node.element;
    if (body.type === "Group" || body.type === "CapturingGroup") {
      const nested = collectQuantifiers(body).filter((entry) => entry.node.min >= 1);
      // Only an unbounded repetition can split the text in an exponential
      // number of ways.
      if (nested.length > 0 && quantifier.node.max === Infinity) {
        risks.push({
          severity: "warning",
          title: "A repetition contains a repetition that matches at least once",
          detail:
            "The inner repetition and the outer repetition can divide the same text in more than one way. The engine tries every division before it gives up.",
          source: quantifier.path
        });
      }
      const alternatives = body.alternatives;
      if (alternatives.length > 1) {
        const firstSets = alternatives.map((alternative) => firstCharacters(alternative, regexFlags));
        for (let left = 0; left < firstSets.length; left += 1) {
          for (let right = left + 1; right < firstSets.length; right += 1) {
            if (overlaps(firstSets[left], firstSets[right])) {
              risks.push({
                severity: "warning",
                title: "The alternatives of a repetition can match the same text",
                detail:
                  "Two branches of the repeated group start with the same characters, so the engine cannot decide which branch to take and tries both.",
                source: quantifier.path
              });
              left = firstSets.length;
              break;
            }
          }
        }
      }
    }
    if (isNullable(body)) {
      risks.push({
        severity: "warning",
        title: "A repetition can match the empty string",
        detail:
          "The repeated group matches nothing at all, so the engine can enter the repetition without making progress and has to back out of it again.",
        source: quantifier.path
      });
    }
  }

  const program = compile(ast);
  let simulation: SimulationResult;
  try {
    simulation = simulate(program, text, budget, flags.includes("i"));
  } catch (cause) {
    if (cause instanceof RangeError) {
      // The recursion of the simulator ran out of stack space, which is
      // another sign of a pattern that backtracks without end.
      simulation = {
        steps: budget,
        maxDepth: MAX_DEPTH,
        matched: false,
        exhausted: true,
        depthExceeded: true,
        captures: [],
        trace: []
      };
    } else {
      throw cause;
    }
  }

  if (simulation.exhausted) {
    risks.push({
      severity: "warning",
      title: `The search did not finish within ${budget.toLocaleString("en-US")} steps`,
      detail:
        "The engine kept backtracking through the pattern without reaching the end of the text. On untrusted input this is the behaviour of a catastrophic backtracking."
    });
  } else if (simulation.depthExceeded) {
    risks.push({
      severity: "warning",
      title: "The search reached the maximum depth",
      detail:
        "The engine entered the repetitions of the pattern again and again without making progress. The number of the steps grows exponentially with the length of the input."
    });
  } else if (simulation.steps > budget / 4) {
    risks.push({
      severity: "info",
      title: `The search needed ${simulation.steps.toLocaleString("en-US")} steps`,
      detail: "The pattern works, but the number of steps grows quickly with the length of the input."
    });
  }

  for (const risk of risks) {
    findings.push(finding(risk.severity, risk.title, risk.detail, risk.source));
  }
  if (program.unsupported) {
    findings.push(
      finding(
        "info",
        "The simulation does not cover every part of the pattern",
        `${program.unsupported}, so the number of steps is an estimate.`,
        "regex"
      )
    );
  }
  if (!risks.length) {
    findings.push(
      finding(
        "info",
        "The pattern shows no sign of catastrophic backtracking",
        `The simulation finished after ${simulation.steps.toLocaleString("en-US")} steps.`
      )
    );
  }

  // The native engine is only used when the analysis found no risk and the
  // simulation shows that the search terminates, so that a pathological
  // pattern cannot block the page.
  const risky = risks.some((risk) => risk.severity === "warning");
  let native: { matched: boolean; index: number; groups: Array<string | undefined>; durationMs: number } | undefined;
  if (!risky && !simulation.exhausted && !simulation.depthExceeded && simulation.steps < 20_000 && text.length <= 5_000) {
    const started = performance.now();
    try {
      const regularExpression = new RegExp(pattern, flags);
      const match = regularExpression.exec(text);
      native = {
        matched: Boolean(match),
        index: match?.index ?? -1,
        groups: match ? Array.from(match).map((value) => value ?? undefined) : [],
        durationMs: Math.round((performance.now() - started) * 1000) / 1000
      };
    } catch (cause) {
      throw new InspectionError(
        `The pattern could not be compiled: ${cause instanceof Error ? cause.message : "the syntax is invalid."}`
      );
    }
  } else {
    findings.push(
      finding(
        "info",
        "The native engine was not used",
        risky
          ? "The analysis found a risk of catastrophic backtracking, so the pattern was not matched with the native engine to keep the page responsive."
          : "The simulation shows that the search is expensive, so the pattern was not matched with the native engine to keep the page responsive."
      )
    );
  }

  const summary = {
    pattern,
    flags,
    inputLength: text.length,
    starHeight: height,
    repetitionNesting: nesting,
    quantifiers: quantifiers.length,
    steps: simulation.steps,
    maxDepth: simulation.maxDepth,
    matched: native?.matched ?? simulation.matched,
    durationMs: native?.durationMs
  };

  return {
    summary,
    findings,
    data: {
      risks,
      simulation: {
        steps: simulation.steps,
        maxDepth: simulation.maxDepth,
        exhausted: simulation.exhausted,
        depthExceeded: simulation.depthExceeded,
        budget,
        trace: simulation.trace
      },
      match: native,
      captures: simulation.captures
    }
  };
}
