# Fixtures of the inspector of the calendars of iCalendar

The fixtures hold the rules of recurrence of **RFC 5545**, the section 3.8.5.3,
and the expansion of every rule that the reference implementation of Python
computes.

## What the fixtures hold

| File | What it holds |
| --- | --- |
| `fixtures.json` | The 38 rules of the RFC, with their start, their limit of expansion, the time zone, and the events of the calendar. |
| `expectations.json` | The occurrences that every rule has to produce: the hour of the wall clock, the moment in UTC, and the offset of the time zone. |
| `calendar.ics` | A calendar that gathers the examples of the RFC: the time zone of the section 4, the meeting of the section 4, and the two recurring events of the section 3.8.5.3 with their dates of exclusion and of addition. |
| `gen_icalendar.py` | The generator of the fixtures. |

## Where the data comes from

| Source | Licence | What it gives |
| --- | --- | --- |
| [RFC 5545](https://www.rfc-editor.org/rfc/rfc5545.txt) (IETF) | The licence of the RFCs of the IETF | The rules of the section 3.8.5.3, the calendar of the section 4, and the properties `EXDATE` and `RDATE` of the sections 3.8.5.1 and 3.8.5.2. |
| [`python-dateutil`](https://pypi.org/project/python-dateutil/) 2.9.0.post0 | Apache-2.0 (the dual licence of PSF) and BSD-3-Clause | The expansion of every rule: the moments of the recurrence and their hour of the wall clock. |
| The database of the time zones of the system | The licence of the tzdata of the IANA | The offsets of the time zone `America/New_York` at every date of the expansion. |

The expansion of the rules of the RFC is computed by `dateutil`, whose
implementation of the recurrence rules follows the same table of RFC 5545 as
the package `rrule` that the engine uses in the browser. The two were compared
over the 38 rules of the fixtures and over 12 rules of the section 3.3.10 of
the RFC: they give the same expansion in every case.

## The time zones

The rules of the RFC are written for the eastern coast of the United States,
and the examples of the RFC show the change of the offset of the summer time:
the meeting of the 26th of October 1997 starts at the same hour of the wall
clock, but its offset goes from `-04:00` to `-05:00`. The fixtures keep that
change, so the engine has to put every occurrence back in the time zone
instead of adding a fixed number of minutes.

The engine reports two cases that the RFC asks to handle like an explicit date
and a time:

* the hour of the wall clock **does not exist**, because the clock jumped over
  it: the clock of `Europe/Berlin` goes from 02:00 to 03:00 on the 31st of
  March 2024;
* the hour of the wall clock **happens twice**, because the clock repeated it:
  the clock of `Europe/Berlin` goes from 03:00 to 02:00 on the 27th of
  October 2024.

## How to regenerate the fixtures

```sh
python3 -m venv /tmp/icalvenv
/tmp/icalvenv/bin/pip install python-dateutil==2.9.0.post0
/tmp/icalvenv/bin/python protocols/toolbox/test/fixtures/icalendar/gen_icalendar.py
```

The script downloads the RFC 5545 to `/tmp/rfc5545.txt`, reads the examples of
the section 3.8.5.3, expands every rule, and writes the three files of the
directory.
