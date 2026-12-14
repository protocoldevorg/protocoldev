# Fixtures of the inspector of the files of SQLite

The fixtures are two real files of SQLite, written by SQLite itself:

* `app.db`: the database of a bookshop with two tables (`authors` and
  `books`), two indexes (`books_isbn` and `books_title`), a summary of more
  than six thousand characters that **overflows** on the pages that follow,
  and four hundred rows that make the root of the table of the books an
  **interior page**;
* `events.wal`: the log of the write-ahead of a second database, with three
  transactions and five frames.

## What the fixtures hold

| File | What it holds |
| --- | --- |
| `app.db` | The database of the bookshop, 23 pages of 4096 bytes. |
| `events.wal` | The log of the write-ahead, 5 frames of 4096 bytes. |
| `fixtures.json` | The names of the two files and the version of SQLite that wrote them. |
| `expectations.json` | The values that the engine has to find. |
| `gen_sqlite.py` | The generator of the fixtures. |

## Where the data comes from

| Source | Licence | What it gives |
| --- | --- | --- |
| The module `sqlite3` of the standard library of Python | Public domain (the licence of SQLite) | The two files: they are written by SQLite 3.51.0, the same library as the command line `sqlite3` of the system. |
| The command line `sqlite3` of the system | Public domain (the licence of SQLite) | The expectations: the size of the pages, the number of the pages, the schema, the rows of the authors, the number of the books, and the length of the long summary. |

The expectations are read back with the command line, so every value of them
is a value that SQLite itself reports. The check of the integrity of the
database returns `ok`.

## The structure that the fixtures exercise

| Page | What it holds |
| --- | --- |
| 1 | The schema of the database (`sqlite_schema`), with the SQL of every table and of every index. |
| 2 | The leaf of the table of the authors, with three rows. |
| 3 | The **interior** page of the table of the books, with nine cells and their children. |
| 4 and 5 | The pages of the **overflow** of the long summary. |
| 6 to 15 | The leaves of the table of the books. |
| 16 | The **interior** page of the index of the numbers. |
| 17 to 19 | The leaves of the index of the numbers. |
| 20 | The **interior** page of the index of the titles. |
| 21 to 23 | The leaves of the index of the titles. |

## The log of the write-ahead

The log holds a header of 32 bytes and five frames. The header carries the
magic `0x377f0682`, the version `3007000`, the size of the pages, the
sequence of the checkpoint, the two salts, and the checksum of the first 24
bytes.

Each frame holds a header of 24 bytes and a page: the number of the page, the
size of the database after the commit, the two salts, and the checksum. The
checksum of a frame is the rolling checksum of the log: it covers the first
eight bytes of the frame and the page, and it starts from the checksum of the
frame before. The engine computes it and compares it with the one that the
file holds.

## A trap that the fixtures catch

The log of the write-ahead carries the name of the database that it belongs
to. A file called `app.db-wal` next to the database of the bookshop is
**replayed into it** by SQLite when the database is opened: the pages of the
log of the other database replace the pages of the bookshop, and the schema
of the first table disappears. The log of the fixtures therefore carries a
name of its own, `events.wal`.

## How to regenerate the fixtures

```sh
python3 protocols/toolbox/test/fixtures/sqlite/gen_sqlite.py
```

The script writes the two files, reads the expectations with the command line
of SQLite, and writes the two files of JSON of the directory.
