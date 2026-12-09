import { CronExpressionParser } from "cron-parser";
import { DateTime } from "luxon";
import { InspectionError, errorMessage, finding, type Finding, type InspectionResult } from "./common";

function validZone(zone: string): string {
  const value = zone.trim() || "UTC";
  const test = DateTime.now().setZone(value);
  if (!test.isValid) throw new InspectionError(`Unknown IANA time zone: ${value}`);
  return value;
}

function occurrences(expression: string, zone: string, from: string, count: number): Array<Record<string, unknown>> {
  const currentDate = DateTime.fromISO(from, { zone: "utc" });
  if (!currentDate.isValid) throw new InspectionError("Enter a valid ISO start date.");
  const interval = CronExpressionParser.parse(expression, {
    currentDate: currentDate.toJSDate(),
    tz: zone,
    strict: false
  });
  return interval.take(count).map((date) => {
    const jsDate = date.toDate();
    const local = DateTime.fromJSDate(jsDate, { zone });
    return {
      local: local.toISO(),
      utc: local.toUTC().toISO(),
      offset: local.offset,
      daylightSaving: local.isInDST,
      zone: local.zoneName
    };
  });
}

export function inspectCronSchedule(expression: string, primaryZone: string, comparisonZone: string, from: string, count = 10): InspectionResult {
  const findings: Finding[] = [];
  if (!expression.trim()) throw new InspectionError("Enter a cron expression.");
  const primary = validZone(primaryZone);
  const comparison = validZone(comparisonZone);
  const amount = Math.max(1, Math.min(100, Math.floor(count) || 10));
  let primaryRuns: Array<Record<string, unknown>> = [];
  let comparisonRuns: Array<Record<string, unknown>> = [];
  try {
    primaryRuns = occurrences(expression, primary, from, amount);
    comparisonRuns = occurrences(expression, comparison, from, amount);
  } catch (cause) {
    throw new InspectionError(`The cron expression could not be parsed: ${errorMessage(cause)}`);
  }

  for (const [index, run] of primaryRuns.entries()) {
    const previous = primaryRuns[index - 1];
    if (previous) {
      const previousUtc = DateTime.fromISO(String(previous.utc));
      const currentUtc = DateTime.fromISO(String(run.utc));
      const elapsedMinutes = currentUtc.diff(previousUtc, "minutes").minutes;
      if (elapsedMinutes === 0) findings.push(finding("warning", "Duplicate UTC instant", "Two occurrences resolve to the same UTC instant.", `runs[${index}]`));
      if (elapsedMinutes > 0 && elapsedMinutes < 60 && String(previous.local).slice(0, 10) === String(run.local).slice(0, 10)) {
        findings.push(finding("info", "DST wall-clock shift", `Only ${elapsedMinutes} UTC minutes separate runs on the same local date. A daylight-saving transition may have repeated or skipped wall-clock time.`, `runs[${index}]`));
      }
    }
  }

  const localKeys = primaryRuns.map((run) => String(run.local).slice(0, 16));
  const duplicateLocal = localKeys.find((value, index) => localKeys.indexOf(value) !== index);
  if (duplicateLocal) findings.push(finding("warning", "Repeated local time", `The local schedule time ${duplicateLocal} occurs more than once.`, "runs"));

  const differences = primaryRuns.map((run, index) => ({
    index,
    primaryLocal: run.local,
    comparisonLocal: comparisonRuns[index]?.local,
    utcOffsetDifferenceMinutes: comparisonRuns[index] ? Number(comparisonRuns[index].offset) - Number(run.offset) : undefined
  }));

  return {
    summary: {
      expression: expression.trim(),
      primaryTimeZone: primary,
      comparisonTimeZone: comparison,
      occurrenceCount: primaryRuns.length,
      daylightSavingOccurrences: primaryRuns.filter((run) => run.daylightSaving).length,
      firstOccurrence: primaryRuns[0]?.local,
      lastOccurrence: primaryRuns.at(-1)?.local
    },
    findings,
    data: { primary: primaryRuns, comparison: comparisonRuns, differences }
  };
}
