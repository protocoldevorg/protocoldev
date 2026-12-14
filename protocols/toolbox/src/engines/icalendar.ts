/**
 * Inspector of the calendars of iCalendar and of the rules of recurrence.
 *
 * A recurring event is a small rule that a program has to expand again and
 * again, and the expansion is where the bugs live: the rule may repeat a
 * meeting at the same hour of the wall clock, the clock of the country may
 * move an hour forward or backward, and the first day of the summer time may
 * fall in the middle of a meeting. The invitation then lands at the wrong
 * hour, and nobody knows why.
 *
 * The engine reads the calendar of RFC 5545, expands the rules of recurrence
 * with the same algorithm as the reference implementation of the
 * specification, and then puts every occurrence back in the time zone of the
 * event to show the hour of the wall clock, the offset of the time zone, the
 * meetings that fall in the hole of the summer time, and the meetings of the
 * hour that the clock repeats.
 */

import { DateTime } from "luxon";
import { RRule } from "rrule";
import { finding, InspectionError, type Finding, type InspectionResult } from "./common";

export type ICalendarMode = "calendar" | "rule";

export interface ICalendarInput {
  mode: ICalendarMode;
  /** The content of a calendar, or a rule of recurrence. */
  payload: string;
  /** The start of the recurrence, when the payload holds only a rule. */
  start?: string;
  /** The time zone of the recurrence, with the name of the IANA database. */
  zone?: string;
  /** The number of the occurrences to show. */
  limit?: number;
}

// ---------------------------------------------------------------------------
// The constants of the specification
// ---------------------------------------------------------------------------

export const WEEKDAYS = ["MO", "TU", "WE", "TH", "FR", "SA", "SU"];

export const FREQUENCIES = ["YEARLY", "MONTHLY", "WEEKLY", "DAILY", "HOURLY", "MINUTELY", "SECONDLY"] as const;

export type Frequency = (typeof FREQUENCIES)[number];

const FREQUENCY_NUMBERS: Record<string, number> = {
  YEARLY: 0,
  MONTHLY: 1,
  WEEKLY: 2,
  DAILY: 3,
  HOURLY: 4,
  MINUTELY: 5,
  SECONDLY: 6
};

// ---------------------------------------------------------------------------
// The calendar of RFC 5545
// ---------------------------------------------------------------------------

export interface IcsProperty {
  name: string;
  parameters: Record<string, string[]>;
  value: string;
}

export interface IcsComponent {
  name: string;
  properties: IcsProperty[];
  components: IcsComponent[];
}

function unescapeText(value: string): string {
  return value.replace(/\\([\\;,nN])/g, (_match, letter: string) =>
    letter === "n" || letter === "N" ? "\n" : letter
  );
}

function unescapeParameter(value: string): string {
  return value.replace(/\\([\\":;])/g, "$1");
}

/** Reads the lines of a calendar. A line that begins with a space or with a
 * tab continues the line before it (RFC 5545, section 3.1). */
export function unfoldLines(text: string): string[] {
  const lines: string[] = [];
  for (const raw of text.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n")) {
    if ((raw.startsWith(" ") || raw.startsWith("\t")) && lines.length) {
      lines[lines.length - 1] += raw.slice(1);
      continue;
    }
    lines.push(raw);
  }
  return lines.filter((line) => line.trim().length > 0);
}

/** Reads a content line: its name, its parameters, and its value. */
export function parseContentLine(line: string): IcsProperty {
  let rest = line;
  let name = "";
  while (rest.length && rest[0] !== ";" && rest[0] !== ":") {
    name += rest[0];
    rest = rest.slice(1);
  }
  const parameters: Record<string, string[]> = {};
  while (rest.startsWith(";")) {
    rest = rest.slice(1);
    let key = "";
    while (rest.length && rest[0] !== "=" && rest[0] !== ";" && rest[0] !== ":") {
      key += rest[0];
      rest = rest.slice(1);
    }
    const values: string[] = [];
    if (rest.startsWith("=")) {
      rest = rest.slice(1);
      if (rest.startsWith('"')) {
        rest = rest.slice(1);
        let value = "";
        while (rest.length) {
          if (rest[0] === "\\" && rest.length > 1) {
            value += rest[0] + rest[1];
            rest = rest.slice(2);
            continue;
          }
          if (rest[0] === '"') {
            rest = rest.slice(1);
            break;
          }
          value += rest[0];
          rest = rest.slice(1);
        }
        values.push(unescapeParameter(value));
      } else {
        let value = "";
        while (rest.length && rest[0] !== ";" && rest[0] !== ":") {
          value += rest[0];
          rest = rest.slice(1);
        }
        for (const part of value.split(",")) values.push(unescapeParameter(part));
      }
    }
    parameters[key.toUpperCase()] = values;
    if (rest.startsWith(";")) rest = rest.slice(1);
  }
  const value = rest.startsWith(":") ? rest.slice(1) : "";
  return { name: name.toUpperCase(), parameters, value };
}

/** Reads a calendar and returns the tree of its components. */
export function parseCalendar(text: string): IcsComponent {
  const root: IcsComponent = { name: "ROOT", properties: [], components: [] };
  const stack: IcsComponent[] = [root];
  for (const line of unfoldLines(text)) {
    const property = parseContentLine(line);
    if (property.name === "BEGIN") {
      const component: IcsComponent = {
        name: property.value.trim().toUpperCase(),
        properties: [],
        components: []
      };
      stack[stack.length - 1].components.push(component);
      stack.push(component);
      continue;
    }
    if (property.name === "END") {
      const name = property.value.trim().toUpperCase();
      if (stack.length > 1) stack.pop();
      else throw new InspectionError(`The calendar closes the component ${name} without opening it.`);
      continue;
    }
    stack[stack.length - 1].properties.push(property);
  }
  if (stack.length !== 1) {
    throw new InspectionError(`The calendar leaves the component ${stack[stack.length - 1].name} open.`);
  }
  return root;
}

/** The properties of a component that carry the name. */
export function propertiesNamed(component: IcsComponent, name: string): IcsProperty[] {
  return component.properties.filter((property) => property.name === name);
}

/** The first property of a component that carries the name. */
export function propertyNamed(component: IcsComponent, name: string): IcsProperty | undefined {
  return component.properties.find((property) => property.name === name);
}

// ---------------------------------------------------------------------------
// The values of the properties
// ---------------------------------------------------------------------------

export type DateValueKind = "date" | "floating" | "utc" | "zoned";

export interface IcsDateValue {
  kind: DateValueKind;
  raw: string;
  year: number;
  month: number;
  day: number;
  hour: number;
  minute: number;
  second: number;
  /** The name of the time zone, when the value carries one. */
  zone?: string;
}

const DATE_VALUE = /^(\d{4})(\d{2})(\d{2})(?:T(\d{2})(\d{2})(\d{2})(Z)?)?$/;

/** Reads the value of a date or of a date and a time. */
export function parseDateValue(value: string, parameters: Record<string, string[]> = {}): IcsDateValue {
  const text = value.trim();
  const match = DATE_VALUE.exec(text);
  if (!match) {
    throw new InspectionError(`The value "${text}" is not a date of RFC 5545.`);
  }
  const zone = parameters.TZID?.[0];
  let kind: DateValueKind = "floating";
  if (match[7] === "Z") kind = "utc";
  else if (zone) kind = "zoned";
  else if (!match[4]) kind = "date";
  return {
    kind,
    raw: text,
    year: Number(match[1]),
    month: Number(match[2]),
    day: Number(match[3]),
    hour: Number(match[4] ?? 0),
    minute: Number(match[5] ?? 0),
    second: Number(match[6] ?? 0),
    ...(zone ? { zone } : {})
  };
}

/** The ISO 8601 form of a date value, without any time zone. */
export function dateValueToIso(value: IcsDateValue): string {
  const pad = (number: number, length = 2) => String(number).padStart(length, "0");
  const date = `${pad(value.year, 4)}-${pad(value.month)}-${pad(value.day)}`;
  if (value.kind === "date") return date;
  return `${date}T${pad(value.hour)}:${pad(value.minute)}:${pad(value.second)}`;
}

/** The moment of a date value, when it carries no time zone. */
export function dateValueToUtc(value: IcsDateValue): Date {
  return new Date(Date.UTC(value.year, value.month - 1, value.day, value.hour, value.minute, value.second));
}

export interface IcsDuration {
  raw: string;
  weeks: number;
  days: number;
  hours: number;
  minutes: number;
  seconds: number;
  /** The duration in seconds. */
  total: number;
}

/** Reads the value of a duration of RFC 5545. */
export function parseDuration(value: string): IcsDuration {
  const text = value.trim();
  const match = /^([+-])?P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/.exec(text);
  if (!match) throw new InspectionError(`The value "${text}" is not a duration of RFC 5545.`);
  const weeks = Number(match[2] ?? 0);
  const days = Number(match[3] ?? 0);
  const hours = Number(match[4] ?? 0);
  const minutes = Number(match[5] ?? 0);
  const seconds = Number(match[6] ?? 0);
  const sign = match[1] === "-" ? -1 : 1;
  const total = sign * (weeks * 604800 + days * 86400 + hours * 3600 + minutes * 60 + seconds);
  return { raw: text, weeks, days, hours, minutes, seconds, total };
}

// ---------------------------------------------------------------------------
// The rule of recurrence
// ---------------------------------------------------------------------------

export interface IcsRrule {
  frequency: Frequency;
  interval: number;
  count?: number;
  until?: IcsDateValue;
  weekStart: string;
  bySecond: number[];
  byMinute: number[];
  byHour: number[];
  byDay: Array<{ weekday: string; ordinal?: number }>;
  byMonthDay: number[];
  byYearDay: number[];
  byWeekNo: number[];
  byMonth: number[];
  bySetPos: number[];
  /** The parts of the rule, in the order of the text. */
  parts: Array<{ name: string; value: string }>;
}

const BYDAY = /^([+-]?\d+)?(MO|TU|WE|TH|FR|SA|SU)$/;

/** Reads a rule of recurrence. */
export function parseRrule(text: string): IcsRrule {
  const parts: Array<{ name: string; value: string }> = [];
  for (const chunk of text.trim().split(";")) {
    if (!chunk.trim()) continue;
    const separator = chunk.indexOf("=");
    if (separator < 0) throw new InspectionError(`The rule "${text}" holds the part "${chunk}" without a value.`);
    parts.push({ name: chunk.slice(0, separator).trim().toUpperCase(), value: chunk.slice(separator + 1).trim() });
  }
  const rule: IcsRrule = {
    frequency: "DAILY",
    interval: 1,
    weekStart: "MO",
    bySecond: [],
    byMinute: [],
    byHour: [],
    byDay: [],
    byMonthDay: [],
    byYearDay: [],
    byWeekNo: [],
    byMonth: [],
    bySetPos: [],
    parts
  };
  const numbers = (value: string) =>
    value
      .split(",")
      .map((item) => Number(item.trim()))
      .filter((item) => Number.isFinite(item));
  for (const part of parts) {
    switch (part.name) {
      case "FREQ": {
        const frequency = part.value.toUpperCase() as Frequency;
        if (!FREQUENCIES.includes(frequency)) {
          throw new InspectionError(`The frequency "${part.value}" is not one of RFC 5545.`);
        }
        rule.frequency = frequency;
        break;
      }
      case "INTERVAL":
        rule.interval = Math.max(1, Number(part.value) || 1);
        break;
      case "COUNT":
        rule.count = Number(part.value);
        break;
      case "UNTIL":
        rule.until = parseDateValue(part.value);
        break;
      case "WKST":
        rule.weekStart = part.value.toUpperCase();
        break;
      case "BYSECOND":
        rule.bySecond = numbers(part.value);
        break;
      case "BYMINUTE":
        rule.byMinute = numbers(part.value);
        break;
      case "BYHOUR":
        rule.byHour = numbers(part.value);
        break;
      case "BYDAY":
        rule.byDay = part.value.split(",").map((item) => {
          const match = BYDAY.exec(item.trim().toUpperCase());
          if (!match) throw new InspectionError(`The day "${item}" of the rule is not one of RFC 5545.`);
          return match[1] ? { weekday: match[2], ordinal: Number(match[1]) } : { weekday: match[2] };
        });
        break;
      case "BYMONTHDAY":
        rule.byMonthDay = numbers(part.value);
        break;
      case "BYYEARDAY":
        rule.byYearDay = numbers(part.value);
        break;
      case "BYWEEKNO":
        rule.byWeekNo = numbers(part.value);
        break;
      case "BYMONTH":
        rule.byMonth = numbers(part.value);
        break;
      case "BYSETPOS":
        rule.bySetPos = numbers(part.value);
        break;
      default:
        break;
    }
  }
  return rule;
}

/** The description of a rule, for the findings. */
export function describeRrule(rule: IcsRrule): string {
  const parts = [`every ${rule.frequency.toLowerCase()}`];
  if (rule.interval > 1) parts.push(`every ${rule.interval} times`);
  if (rule.byDay.length) {
    parts.push(
      `on ${rule.byDay
        .map((day) => (day.ordinal ? `${day.ordinal}${day.weekday.toLowerCase()}` : day.weekday.toLowerCase()))
        .join(", ")}`
    );
  }
  if (rule.byMonthDay.length) parts.push(`on the ${rule.byMonthDay.join(", ")} of the month`);
  if (rule.byMonth.length) parts.push(`in the ${rule.byMonth.join(", ")} of the year`);
  if (rule.count) parts.push(`${rule.count} times`);
  if (rule.until) parts.push(`until ${rule.until.raw}`);
  return parts.join(", ");
}

// ---------------------------------------------------------------------------
// The expansion
// ---------------------------------------------------------------------------

export interface IcsOccurrence {
  /** The number of the occurrence in the set. */
  index: number;
  /** The hour of the wall clock of the event. */
  wallClock: string;
  /** The moment of the occurrence, in UTC. */
  utc: string;
  /** The offset of the time zone, in minutes. */
  offset: number;
  /** The offset of the time zone, as it is written. */
  offsetName: string;
  /** The hour of the wall clock does not exist: the clock jumped over it. */
  gap: boolean;
  /** The hour of the wall clock happens twice: the clock repeated it. */
  ambiguous: boolean;
  /** Where the occurrence comes from. */
  source: "rule" | "start" | "rdate";
}

export interface IcsTimeZone {
  identifier: string;
  /** The observances of the time zone: the standard time and the summer time. */
  observances: Array<{
    type: string;
    start: string;
    offsetFrom: string;
    offsetTo: string;
    names: string[];
  }>;
}

export interface IcsEvent {
  uid: string;
  summary: string;
  start?: IcsDateValue;
  end?: IcsDateValue;
  duration?: IcsDuration;
  rule?: IcsRrule;
  ruleText?: string;
  rdates: IcsDateValue[];
  exdates: IcsDateValue[];
  recurrenceId?: IcsDateValue;
  timeZone?: IcsTimeZone;
  occurrences: IcsOccurrence[];
}

function offsetName(minutes: number): string {
  const sign = minutes < 0 ? "-" : "+";
  const absolute = Math.abs(minutes);
  return `${sign}${String(Math.floor(absolute / 60)).padStart(2, "0")}:${String(absolute % 60).padStart(2, "0")}`;
}

/** The values of the property EXDATE or of the property RDATE. */
function readDateList(component: IcsComponent, name: string): IcsDateValue[] {
  const values: IcsDateValue[] = [];
  for (const property of propertiesNamed(component, name)) {
    for (const part of property.value.split(",")) {
      if (!part.trim()) continue;
      values.push(parseDateValue(part, property.parameters));
    }
  }
  return values;
}

/** Reads the time zone of a calendar. */
function readTimeZone(component: IcsComponent): IcsTimeZone | undefined {
  const identifier = propertyNamed(component, "TZID")?.value.trim();
  if (!identifier) return undefined;
  const observances: IcsTimeZone["observances"] = [];
  for (const child of component.components) {
    if (child.name !== "STANDARD" && child.name !== "DAYLIGHT") continue;
    observances.push({
      type: child.name,
      start: propertyNamed(child, "DTSTART")?.value.trim() ?? "",
      offsetFrom: propertyNamed(child, "TZOFFSETFROM")?.value.trim() ?? "",
      offsetTo: propertyNamed(child, "TZOFFSETTO")?.value.trim() ?? "",
      names: propertiesNamed(child, "TZNAME").map((property) => property.value.trim())
    });
  }
  return { identifier, observances };
}

/** Reads the events of a calendar. */
export function readEvents(calendar: IcsComponent): IcsEvent[] {
  const timeZones = calendar.components
    .filter((component) => component.name === "VTIMEZONE")
    .map((component) => readTimeZone(component))
    .filter((zone): zone is IcsTimeZone => Boolean(zone));
  const events: IcsEvent[] = [];
  for (const component of calendar.components.filter((item) => item.name === "VEVENT")) {
    const startProperty = propertyNamed(component, "DTSTART");
    const endProperty = propertyNamed(component, "DTEND");
    const durationProperty = propertyNamed(component, "DURATION");
    const ruleProperty = propertyNamed(component, "RRULE");
    const event: IcsEvent = {
      uid: propertyNamed(component, "UID")?.value.trim() ?? "",
      summary: propertyNamed(component, "SUMMARY") ? unescapeText(propertyNamed(component, "SUMMARY")!.value) : "",
      rdates: readDateList(component, "RDATE"),
      exdates: readDateList(component, "EXDATE"),
      occurrences: []
    };
    if (startProperty) event.start = parseDateValue(startProperty.value, startProperty.parameters);
    if (endProperty) event.end = parseDateValue(endProperty.value, endProperty.parameters);
    if (durationProperty) event.duration = parseDuration(durationProperty.value);
    if (ruleProperty) {
      event.ruleText = ruleProperty.value.trim();
      event.rule = parseRrule(ruleProperty.value);
    }
    const recurrence = propertyNamed(component, "RECURRENCE-ID");
    if (recurrence) event.recurrenceId = parseDateValue(recurrence.value, recurrence.parameters);
    if (event.start?.zone) {
      event.timeZone = timeZones.find((zone) => zone.identifier === event.start?.zone);
    }
    events.push(event);
  }
  return events;
}

/** The options of the package that expands the rules. */
function ruleOptions(rule: IcsRrule, start: IcsDateValue, until?: Date): Record<string, unknown> {
  const options: Record<string, unknown> = {
    freq: FREQUENCY_NUMBERS[rule.frequency],
    interval: rule.interval,
    dtstart: dateValueToUtc(start)
  };
  if (rule.count) options.count = rule.count;
  if (until) options.until = until;
  if (rule.bySecond.length) options.bysecond = rule.bySecond;
  if (rule.byMinute.length) options.byminute = rule.byMinute;
  if (rule.byHour.length) options.byhour = rule.byHour;
  if (rule.byDay.length) {
    options.byweekday = rule.byDay.map((day) => ({
      weekday: WEEKDAYS.indexOf(day.weekday),
      ...(day.ordinal ? { n: day.ordinal } : {})
    }));
  }
  if (rule.byMonthDay.length) options.bymonthday = rule.byMonthDay;
  if (rule.byYearDay.length) options.byyearday = rule.byYearDay;
  if (rule.byWeekNo.length) options.byweekno = rule.byWeekNo;
  if (rule.byMonth.length) options.bymonth = rule.byMonth;
  if (rule.bySetPos.length) options.bysetpos = rule.bySetPos;
  const weekStart = WEEKDAYS.indexOf(rule.weekStart);
  if (weekStart >= 0) options.wkst = weekStart;
  return options;
}

/** The moments of the wall clock of a set of dates, in UTC. */
function wallClockOf(date: Date): string {
  const pad = (number: number) => String(number).padStart(2, "0");
  return `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())}T${pad(date.getUTCHours())}:${pad(
    date.getUTCMinutes()
  )}:${pad(date.getUTCSeconds())}`;
}

/** Puts a moment of the wall clock back in a time zone and describes it. */
export function describeInZone(wallClock: string, zone: string): {
  utc: string;
  offset: number;
  offsetName: string;
  gap: boolean;
  ambiguous: boolean;
} {
  const local = DateTime.fromISO(wallClock, { zone });
  const round = local.toUTC().setZone(zone);
  const gap = round.toFormat("yyyy-MM-dd'T'HH:mm") !== wallClock.slice(0, 16);
  const ambiguous = local.getPossibleOffsets().length > 1;
  return {
    utc: local.toUTC().toISO({ suppressMilliseconds: true }) ?? "",
    offset: local.offset,
    offsetName: offsetName(local.offset),
    gap,
    ambiguous
  };
}

/** The result of the expansion of a recurrence. */
export interface IcsExpansion {
  /** The occurrences of the set. */
  occurrences: IcsOccurrence[];
  /** The occurrences that an EXDATE removes. */
  excluded: IcsOccurrence[];
}

/** Expands the recurrence of an event. */
export function expandEvent(event: IcsEvent, limit: number): IcsExpansion {
  const start = event.start;
  if (!start) return { occurrences: [], excluded: [] };
  const zone = start.zone ?? "";
  const occurrences: IcsOccurrence[] = [];
  const seen = new Set<string>();
  const push = (wallClock: string, source: IcsOccurrence["source"]) => {
    if (seen.has(wallClock)) return;
    seen.add(wallClock);
    const described = zone ? describeInZone(wallClock, zone) : {
      utc: `${wallClock}Z`,
      offset: 0,
      offsetName: "+00:00",
      gap: false,
      ambiguous: false
    };
    occurrences.push({
      index: occurrences.length,
      wallClock,
      utc: described.utc,
      offset: described.offset,
      offsetName: described.offsetName,
      gap: described.gap,
      ambiguous: described.ambiguous,
      source
    });
  };

  if (event.rule) {
    // The rule is expanded in the hour of the wall clock: the time zone only
    // matters when the occurrences are put back in it.
    let until: Date | undefined;
    if (event.rule.until) {
      // The rule is expanded in the hour of the wall clock: the end of the
      // rule has to be put in the same frame before the comparison.
      if (event.rule.until.kind === "utc" && zone) {
        const local = DateTime.fromJSDate(dateValueToUtc(event.rule.until), { zone });
        until = new Date(
          Date.UTC(
            local.year,
            local.month - 1,
            local.day,
            local.hour,
            local.minute,
            local.second
          )
        );
      } else if (zone) {
        until = dateValueToUtc(event.rule.until);
      } else {
        until = dateValueToUtc(event.rule.until);
      }
    }
    const rule = new RRule(ruleOptions(event.rule, start, until));
    const dates = rule.all((_date, index) => index < limit);
    for (const date of dates) push(wallClockOf(date), "rule");
  }
  // The start of the event belongs to the set of the recurrence.
  push(dateValueToIso(start), "start");
  for (const rdate of event.rdates) push(dateValueToIso(rdate), "rdate");

  occurrences.sort((left, right) => left.wallClock.localeCompare(right.wallClock));
  const excludedKeys = new Set(event.exdates.map((value) => dateValueToIso(value).slice(0, 16)));
  const excluded = occurrences.filter((occurrence) => excludedKeys.has(occurrence.wallClock.slice(0, 16)));
  const kept = occurrences.filter((occurrence) => !excludedKeys.has(occurrence.wallClock.slice(0, 16)));
  kept.forEach((occurrence, index) => {
    occurrence.index = index;
  });
  return { occurrences: kept, excluded };
}

// ---------------------------------------------------------------------------
// The findings
// ---------------------------------------------------------------------------

function checkZone(zone: string, findings: Finding[]): boolean {
  if (!zone) return true;
  const valid = DateTime.local().setZone(zone).isValid;
  if (!valid) {
    findings.push(
      finding(
        "error",
        "The time zone of the event is unknown",
        `The name "${zone}" is not in the database of the browser, so the hour of the wall clock cannot be computed.`
      )
    );
  }
  return valid;
}

function inspectEvent(event: IcsEvent, limit: number, findings: Finding[]): IcsEvent {
  if (!event.start) {
    findings.push(finding("warning", "The event has no start", "Without a DTSTART, the recurrence cannot be expanded."));
    return event;
  }
  const zone = event.start.zone ?? "";
  const known = checkZone(zone, findings);
  if (event.timeZone) {
    if (zone && zone.includes("/")) {
      findings.push(
        finding(
          "warning",
          "The calendar defines the rules of a time zone of the database",
          `The component VTIMEZONE redefines "${zone}", whose rules the browser already knows: the two may disagree.`
        )
      );
    }
  }
  if (event.rule) {
    if (!event.rule.count && !event.rule.until) {
      findings.push(
        finding(
          "warning",
          "The rule never ends",
          "The rule holds neither COUNT nor UNTIL: the event repeats for ever."
        )
      );
    }
    if (event.rule.until && event.rule.until.kind !== "utc" && (event.start.kind === "utc" || event.start.kind === "zoned")) {
      findings.push(
        finding(
          "warning",
          "The end of the rule is not in UTC",
          "RFC 5545 asks for a date in UTC when the start of the event carries a time zone."
        )
      );
    }
    if (event.rule.count && event.rule.until) {
      findings.push(
        finding("warning", "The rule holds COUNT and UNTIL", "RFC 5545 asks for only one of them.")
      );
    }
    findings.push(
      finding("info", "The rule of the event", describeRrule(event.rule))
    );
  }
  if (!known) return event;

  const expansion = expandEvent(event, limit);
  const occurrences = expansion.occurrences;
  event.occurrences = occurrences;
  if (!occurrences.length) {
    findings.push(finding("warning", "The recurrence is empty", "No occurrence matches the rule."));
    return event;
  }

  for (const exdate of event.exdates) {
    const key = dateValueToIso(exdate).slice(0, 16);
    const matches = expansion.excluded.some((occurrence) => occurrence.wallClock.slice(0, 16) === key);
    if (!matches) {
      findings.push(
        finding(
          "info",
          "An excluded date matches no occurrence",
          `The date ${key} is not one of the occurrences of the recurrence.`
        )
      );
    }
  }
  for (const occurrence of occurrences) {
    if (occurrence.gap) {
      findings.push(
        finding(
          "error",
          "An occurrence falls in the hole of the summer time",
          `The hour of the wall clock ${occurrence.wallClock.slice(0, 16)} does not exist in ${zone}: the clock jumps over it, and the event starts an hour later.`,
          `occurrences[${occurrence.index}]`
        )
      );
    }
    if (occurrence.ambiguous) {
      findings.push(
        finding(
          "warning",
          "An occurrence falls in the hour that the clock repeats",
          `The hour of the wall clock ${occurrence.wallClock.slice(0, 16)} happens twice in ${zone}: the event may start an hour earlier or later.`,
          `occurrences[${occurrence.index}]`
        )
      );
    }
  }
  for (let index = 1; index < occurrences.length; index += 1) {
    const previous = occurrences[index - 1];
    const current = occurrences[index];
    if (previous.offset === current.offset) continue;
    const shift = current.offset - previous.offset;
    findings.push(
      finding(
        "info",
        "The offset of the time zone changes",
        `Between ${previous.wallClock.slice(0, 16)} and ${current.wallClock.slice(0, 16)}, the offset of ${zone} goes from ${
          previous.offsetName
        } to ${current.offsetName}, a shift of ${shift > 0 ? "+" : ""}${shift} minutes.`,
        `occurrences[${index}]`
      )
    );
  }
  if (event.rule && event.start) {
    const startKey = dateValueToIso(event.start).slice(0, 16);
    const matches = occurrences.some((occurrence) => occurrence.wallClock.slice(0, 16) === startKey);
    const fromRule = occurrences.some((occurrence) => occurrence.source === "rule" && occurrence.wallClock.slice(0, 16) === startKey);
    if (!fromRule) {
      findings.push(
        finding(
          "info",
          "The start of the event does not match the rule",
          `The date ${startKey} is not one of the occurrences of the rule: RFC 5545 leaves the recurrence undefined in that case.`
        )
      );
    } else if (!matches) {
      findings.push(
        finding("info", "The start of the event is excluded", "An EXDATE removes the first occurrence.")
      );
    }
  }
  return event;
}

// ---------------------------------------------------------------------------
// The inspector
// ---------------------------------------------------------------------------

export function inspectCalendar(input: ICalendarInput): InspectionResult {
  const mode = input.mode ?? "calendar";
  const limit = Math.min(Math.max(Number(input.limit) || 50, 1), 500);
  const findings: Finding[] = [];
  let events: IcsEvent[] = [];

  if (mode === "rule") {
    const ruleText = (input.payload ?? "").trim();
    if (!ruleText) throw new InspectionError("The rule of recurrence is empty.");
    const rule = parseRrule(ruleText);
    const startText = (input.start ?? "").trim();
    if (!startText) throw new InspectionError("The start of the recurrence is needed to expand the rule.");
    const start = parseDateValue(startText);
    // A start in UTC already carries its own offset: a time zone would change it.
    if (input.zone && start.kind !== "utc") {
      start.zone = input.zone;
      start.kind = "zoned";
    }
    const event: IcsEvent = {
      uid: "",
      summary: "",
      start,
      rule,
      ruleText,
      rdates: [],
      exdates: [],
      occurrences: []
    };
    events = [event];
  } else {
    const payload = (input.payload ?? "").trim();
    if (!payload) throw new InspectionError("The calendar is empty.");
    const calendar = parseCalendar(payload);
    const components = calendar.components.filter((component) => component.name === "VCALENDAR");
    if (!components.length) {
      throw new InspectionError("The payload holds no VCALENDAR component.");
    }
    events = readEvents(components[0]);
    if (!events.length) {
      findings.push(finding("warning", "The calendar holds no event", "Only the components of the calendar were read."));
    }
    for (const component of components[0].components) {
      if (component.name === "VTIMEZONE") {
        const zone = readTimeZone(component);
        if (zone) {
          findings.push(
            finding(
              "info",
              `The calendar carries the time zone ${zone.identifier}`,
              `Its component holds ${zone.observances.length} observances.`
            )
          );
        }
      }
    }
  }

  for (const event of events) inspectEvent(event, limit, findings);

  const occurrences = events.flatMap((event) => event.occurrences);
  const zones = Array.from(new Set(events.map((event) => event.start?.zone).filter((zone): zone is string => Boolean(zone))));
  return {
    summary: {
      mode: mode === "rule" ? "Rule of recurrence" : "Calendar",
      events: events.length,
      occurrences: occurrences.length,
      zones,
      recurring: events.filter((event) => event.rule).length
    },
    findings,
    data: {
      events: events.map((event) => ({
        uid: event.uid,
        summary: event.summary,
        start: event.start ? { ...event.start, iso: dateValueToIso(event.start) } : undefined,
        end: event.end ? { ...event.end, iso: dateValueToIso(event.end) } : undefined,
        duration: event.duration,
        rule: event.rule
          ? {
              ...event.rule,
              until: event.rule.until ? { ...event.rule.until, iso: dateValueToIso(event.rule.until) } : undefined,
              description: describeRrule(event.rule)
            }
          : undefined,
        rdates: event.rdates.map((value) => dateValueToIso(value)),
        exdates: event.exdates.map((value) => dateValueToIso(value)),
        timeZone: event.timeZone,
        occurrences: event.occurrences
      }))
    }
  };
}
