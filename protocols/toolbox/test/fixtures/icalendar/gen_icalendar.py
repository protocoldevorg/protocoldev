#!/usr/bin/env python3
"""Builds the fixtures of the inspector of the calendars of iCalendar.

The rules of recurrence come from the examples of RFC 5545, section 3.8.5.3.
The expansion of every rule is computed with ``dateutil``, the reference
implementation of the recurrence rules of Python, and the hours of the wall
clock are computed with the database of the time zones of the system.

The script writes:

* ``fixtures.json``: the rules, the calendars, and the events;
* ``expectations.json``: the occurrences that the engine has to find;
* ``calendar.ics``: a calendar that gathers the examples of the RFC.

To regenerate the fixtures:

    python3 -m venv /tmp/icalvenv
    /tmp/icalvenv/bin/pip install python-dateutil==2.9.0.post0
    /tmp/icalvenv/bin/python protocols/toolbox/test/fixtures/icalendar/gen_icalendar.py
"""

import json
import os
import re
import urllib.request
from datetime import datetime
from zoneinfo import ZoneInfo

from dateutil.rrule import rrule, weekday

HERE = os.path.dirname(os.path.abspath(__file__))
RFC_URL = "https://www.rfc-editor.org/rfc/rfc5545.txt"
RFC_PATH = "/tmp/rfc5545.txt"
ZONE = "America/New_York"

# The number of the occurrences of the rules that never end.
LIMIT = 12
# The number of the occurrences of the rules that end.
FULL = 200


def fetch_rfc() -> str:
    if not os.path.exists(RFC_PATH):
        urllib.request.urlretrieve(RFC_URL, RFC_PATH)
    with open(RFC_PATH, encoding="utf-8") as handle:
        return handle.read()


def extract_examples(text: str):
    """Reads the examples of the rules of section 3.8.5.3 of the RFC."""
    # The last occurrence is the section itself: the first one is the table of contents.
    start = text.rindex("3.8.5.3.  Recurrence Rule")
    end = text.index("3.8.6.  Alarm Component Properties", start)
    section = text[start:end]
    blocks = re.split(r"\n\s*==>", section)
    examples = []
    for block in blocks:
        matches = re.findall(
            r"DTSTART;TZID=America/New_York:(\d{8}T\d{6})\s*\n\s*RRULE:([^\n]+(?:\n\s+[^\n]+)*)",
            block,
        )
        if not matches:
            continue
        dtstart, rule = matches[0]
        rule = " ".join(line.strip() for line in rule.split("\n"))
        # The block may hold several variants: the first one is the example.
        rule = re.split(r"\s+or\s+|\s{2,}", rule)[0].strip()
        # The folded lines of the RFC carry a space after the semicolon.
        rule = rule.replace("; ", ";")
        if rule.startswith("RRULE:"):
            rule = rule[len("RRULE:") :]
        examples.append({"dtstart": dtstart, "rrule": rule})
    return examples


FREQUENCIES = {
    "YEARLY": 0,
    "MONTHLY": 1,
    "WEEKLY": 2,
    "DAILY": 3,
    "HOURLY": 4,
    "MINUTELY": 5,
    "SECONDLY": 6,
}

WEEKDAYS = {"MO": 0, "TU": 1, "WE": 2, "TH": 3, "FR": 4, "SA": 5, "SU": 6}


def build_rule(text, dtstart):
    """Builds the rule of dateutil and keeps the hour of the wall clock."""
    parts = {}
    for chunk in text.split(";"):
        if not chunk.strip():
            continue
        name, _, value = chunk.partition("=")
        parts[name.strip().upper()] = value.strip()
    options = {"dtstart": dtstart}
    if "FREQ" in parts:
        options["freq"] = FREQUENCIES[parts["FREQ"].upper()]
    if "INTERVAL" in parts:
        options["interval"] = int(parts["INTERVAL"])
    if "COUNT" in parts:
        options["count"] = int(parts["COUNT"])
    if "UNTIL" in parts:
        # The RFC asks for the end of the rule in UTC when the start carries a time zone.
        options["until"] = datetime.strptime(parts["UNTIL"], "%Y%m%dT%H%M%SZ").replace(tzinfo=ZoneInfo("UTC"))
    if "WKST" in parts:
        options["wkst"] = WEEKDAYS[parts["WKST"].upper()]
    for name, key in (
        ("BYMONTH", "bymonth"),
        ("BYMONTHDAY", "bymonthday"),
        ("BYYEARDAY", "byyearday"),
        ("BYWEEKNO", "byweekno"),
        ("BYHOUR", "byhour"),
        ("BYMINUTE", "byminute"),
        ("BYSECOND", "bysecond"),
        ("BYSETPOS", "bysetpos"),
    ):
        if name in parts:
            options[key] = [int(item) for item in parts[name].split(",")]
    if "BYDAY" in parts:
        days = []
        for item in parts["BYDAY"].split(","):
            item = item.strip().upper()
            ordinal = ""
            while item and item[0] in "+-0123456789":
                ordinal += item[0]
                item = item[1:]
            days.append(weekday(WEEKDAYS[item], int(ordinal) if ordinal else None))
        options["byweekday"] = days
    return rrule(**options)


def expand(example, zone=ZONE, limit=LIMIT):
    """Expands a rule with dateutil and describes every occurrence."""
    dtstart = datetime.strptime(example["dtstart"], "%Y%m%dT%H%M%S").replace(tzinfo=ZoneInfo(zone))
    rule = build_rule(example["rrule"], dtstart)
    occurrences = []
    for index, moment in enumerate(rule):
        if index >= limit:
            break
        local = moment.astimezone(ZoneInfo(zone))
        offset = local.utcoffset().total_seconds() // 60
        occurrences.append(
            {
                "wallClock": local.strftime("%Y-%m-%dT%H:%M:%S"),
                "utc": moment.astimezone(ZoneInfo("UTC")).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "offset": int(offset),
                "offsetName": "{}{:02d}:{:02d}".format(
                    "+" if offset >= 0 else "-", abs(int(offset)) // 60, abs(int(offset)) % 60
                ),
            }
        )
    return occurrences


def calendar_text() -> str:
    """The calendar of the examples of the RFC."""
    return "\n".join(
        [
            "BEGIN:VCALENDAR",
            "VERSION:2.0",
            "PRODID:-//RFC 5545//Examples//EN",
            "BEGIN:VTIMEZONE",
            "TZID:America/New_York",
            "BEGIN:STANDARD",
            "DTSTART:19981025T020000",
            "TZOFFSETFROM:-0400",
            "TZOFFSETTO:-0500",
            "TZNAME:EST",
            "END:STANDARD",
            "BEGIN:DAYLIGHT",
            "DTSTART:19990404T020000",
            "TZOFFSETFROM:-0500",
            "TZOFFSETTO:-0400",
            "TZNAME:EDT",
            "END:DAYLIGHT",
            "END:VTIMEZONE",
            "BEGIN:VEVENT",
            "DTSTAMP:19980309T231000Z",
            "UID:guid-1.example.com",
            "ORGANIZER:mailto:mrbig@example.com",
            "ATTENDEE;RSVP=TRUE;ROLE=REQ-PARTICIPANT;CUTYPE=GROUP:",
            " mailto:employee-A@example.com",
            "DESCRIPTION:Project XYZ Review Meeting",
            "CATEGORIES:MEETING",
            "CLASS:PUBLIC",
            "CREATED:19980309T130000Z",
            "SUMMARY:XYZ Project Review",
            "DTSTART;TZID=America/New_York:19980312T083000",
            "DTEND;TZID=America/New_York:19980312T093000",
            "LOCATION:1CP Conference Room 4350",
            "END:VEVENT",
            "BEGIN:VEVENT",
            "DTSTAMP:19960704T120000Z",
            "UID:uid1@example.com",
            "DTSTART;TZID=America/New_York:19970902T090000",
            "RRULE:FREQ=DAILY;COUNT=10",
            "EXDATE;TZID=America/New_York:19970905T090000",
            "RDATE;TZID=America/New_York:19970908T140000",
            "SUMMARY:Daily for 10 occurrences",
            "END:VEVENT",
            "BEGIN:VEVENT",
            "DTSTAMP:19960704T120000Z",
            "UID:daily-until@example.com",
            "DTSTART;TZID=America/New_York:19970902T090000",
            "RRULE:FREQ=DAILY;UNTIL=19971224T000000Z",
            "SUMMARY:Daily until December 24, 1997",
            "END:VEVENT",
            "END:VCALENDAR",
            "",
        ]
    )


def main() -> None:
    text = fetch_rfc()
    examples = extract_examples(text)
    if len(examples) < 20:
        raise SystemExit(f"Only {len(examples)} examples were read from the RFC.")

    fixtures = {
        "zone": ZONE,
        "limit": LIMIT,
        "rules": [],
        "calendar": "calendar.ics",
        "events": [
            {
                "uid": "uid1@example.com",
                "summary": "Daily for 10 occurrences",
                "rule": "FREQ=DAILY;COUNT=10",
                "exdates": ["19970905T090000"],
                "rdates": ["19970908T140000"],
            },
            {
                "uid": "daily-until@example.com",
                "summary": "Daily until December 24, 1997",
                "rule": "FREQ=DAILY;UNTIL=19971224T000000Z",
            },
        ],
    }
    expectations = {"rules": {}, "calendar": {}}

    for index, example in enumerate(examples):
        name = "rfc-{0:02d}".format(index)
        # The rules that end are expanded completely, the others are cut.
        ends = "COUNT=" in example["rrule"] or "UNTIL=" in example["rrule"]
        limit = FULL if ends else LIMIT
        occurrences = expand(example, limit=limit)
        fixtures["rules"].append({**example, "name": name, "limit": limit})
        expectations["rules"][name] = {
            "dtstart": example["dtstart"],
            "rrule": example["rrule"],
            "occurrences": occurrences,
        }

    # The events of the calendar.
    for event in fixtures["events"]:
        key = event["uid"]
        example = {"dtstart": "19970902T090000", "rrule": event["rule"]}
        occurrences = expand(example)
        excluded = set(event.get("exdates", []))
        added = [
            {
                "wallClock": datetime.strptime(value, "%Y%m%dT%H%M%S")
                .replace(tzinfo=ZoneInfo(ZONE))
                .strftime("%Y-%m-%dT%H:%M:%S"),
                "utc": datetime.strptime(value, "%Y%m%dT%H%M%S")
                .replace(tzinfo=ZoneInfo(ZONE))
                .astimezone(ZoneInfo("UTC"))
                .strftime("%Y-%m-%dT%H:%M:%SZ"),
                "offset": -240,
                "offsetName": "-04:00",
            }
            for value in event.get("rdates", [])
        ]
        kept = []
        for occurrence in occurrences:
            compact = datetime.strptime(occurrence["wallClock"], "%Y-%m-%dT%H:%M:%S").strftime("%Y%m%dT%H%M%S")
            if compact in excluded:
                continue
            kept.append(occurrence)
        expectations["calendar"][key] = {
            "occurrences": sorted(kept + added, key=lambda item: item["wallClock"])
        }

    with open(os.path.join(HERE, "fixtures.json"), "w", encoding="utf-8") as handle:
        json.dump(fixtures, handle, indent=1)
        handle.write("\n")
    with open(os.path.join(HERE, "expectations.json"), "w", encoding="utf-8") as handle:
        json.dump(expectations, handle, indent=1)
        handle.write("\n")
    with open(os.path.join(HERE, "calendar.ics"), "w", encoding="utf-8") as handle:
        handle.write(calendar_text())
    print(f"{len(examples)} rules and {len(fixtures['events'])} events were written.")


if __name__ == "__main__":
    main()
