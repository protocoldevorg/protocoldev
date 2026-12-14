#!/usr/bin/env python3
"""Builds the fixtures of the inspector of the files of SQLite.

The fixtures are two real files of SQLite:

* ``app.db``: a database of a bookshop with two tables, two indexes, a long
  summary that overflows on the pages that follow, and four hundred rows that
  make the root of the table an interior page;
* ``app.db-wal``: the log of the write-ahead of a second database, with three
  transactions.

The files are written by SQLite itself, through the module ``sqlite3`` of the
standard library of Python, which is linked against the same library as the
command line ``sqlite3`` of the system. The expectations are read back with
the command line, so every value of the expectations is a value that SQLite
reports.

To regenerate the fixtures:

    python3 protocols/toolbox/test/fixtures/sqlite/gen_sqlite.py
"""

import json
import os
import shutil
import sqlite3
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(HERE, "app.db")
# The log carries a name of its own: a file called "app.db-wal" next to the
# database of the bookshop would be replayed into it by SQLite, and the pages
# of the log of the other database would replace the pages of the bookshop.
WAL = os.path.join(HERE, "events.wal")
# The database of the log is written in a directory of its own: the files of
# SQLite carry the name of their database, and the two would mix otherwise.
SCRATCH = os.path.join(HERE, ".scratch")

LONG_SUMMARY = "Compilers, the bug that started the field of computer science, and the rise of the compiler. " * 120


def build_database() -> None:
    """Writes the database of the bookshop."""
    if os.path.exists(DATABASE):
        os.remove(DATABASE)
    connection = sqlite3.connect(DATABASE)
    connection.execute("PRAGMA page_size = 4096")
    connection.execute("PRAGMA journal_mode = DELETE")
    connection.execute(
        """CREATE TABLE authors (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  country TEXT
)"""
    )
    connection.execute(
        """CREATE TABLE books (
  id INTEGER PRIMARY KEY,
  author_id INTEGER REFERENCES authors(id),
  title TEXT NOT NULL,
  isbn TEXT,
  summary TEXT,
  published INTEGER
)"""
    )
    connection.execute(
        "INSERT INTO authors (name, country) VALUES ('Ada Lovelace', 'GB'), ('Alan Turing', 'GB'), ('Grace Hopper', 'US')"
    )
    connection.execute(
        "INSERT INTO books (author_id, title, isbn, summary, published)"
        " VALUES (1, 'Notes on the Analytical Engine', '978-1-4028-9462-6',"
        " 'The first published algorithm intended for a machine.', 1843)"
    )
    connection.execute(
        "INSERT INTO books (author_id, title, isbn, summary, published)"
        " VALUES (2, 'Computing Machinery and Intelligence', '978-0-262-51757-2',"
        " 'A proposal for the Turing test.', 1950)"
    )
    connection.execute(
        "INSERT INTO books (author_id, title, isbn, summary, published)"
        " VALUES (3, 'The Education of a Computer', '978-0-306-40615-0', ?, 1952)",
        (LONG_SUMMARY,),
    )
    for number in range(400):
        connection.execute(
            "INSERT INTO books (author_id, title, isbn, summary, published) VALUES (?, ?, ?, ?, ?)",
            (
                number % 3 + 1,
                f"The book number {number}",
                f"978-1-{number:06d}-0000-0",
                f"A summary of the book number {number}.",
                1900 + number % 100,
            ),
        )
    connection.execute("CREATE INDEX books_isbn ON books (isbn)")
    connection.execute("CREATE INDEX books_title ON books (title COLLATE NOCASE)")
    connection.commit()
    connection.close()


def build_wal() -> None:
    """Writes the log of the write-ahead of a second database."""
    if not os.path.isdir(SCRATCH):
        os.makedirs(SCRATCH)
    path = os.path.join(SCRATCH, "wal.db")
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(path + suffix):
            os.remove(path + suffix)
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA page_size = 4096")
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, name TEXT, at INTEGER)")
    connection.execute("INSERT INTO events (name, at) VALUES ('first', 1)")
    connection.commit()
    connection.execute("INSERT INTO events (name, at) VALUES ('second', 2)")
    connection.commit()
    connection.execute("UPDATE events SET at = 3 WHERE id = 1")
    connection.commit()
    # The log is copied before the connection closes: SQLite checks the log
    # back into the database and removes it when the last connection closes.
    shutil.copy(path + "-wal", WAL)
    connection.close()
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(path + suffix):
            os.remove(path + suffix)
    os.rmdir(SCRATCH)


def query(database: str, sql: str):
    """Reads a value with the command line of SQLite."""
    output = subprocess.run(
        ["sqlite3", database, sql], capture_output=True, text=True, check=True
    ).stdout
    return [line.split("|") for line in output.strip().split("\n") if line]


def main() -> None:
    build_database()
    build_wal()

    schema = query(DATABASE, "SELECT type, name, tbl_name, rootpage FROM sqlite_schema ORDER BY rootpage")
    integrity = query(DATABASE, "PRAGMA integrity_check")[0][0]
    page_size = int(query(DATABASE, "PRAGMA page_size")[0][0])
    page_count = int(query(DATABASE, "PRAGMA page_count")[0][0])
    encoding = query(DATABASE, "PRAGMA encoding")[0][0]
    authors = query(DATABASE, "SELECT id, name, country FROM authors ORDER BY id")
    book = query(DATABASE, "SELECT id, title, length(summary) FROM books WHERE id = 3")[0]
    frames = (os.path.getsize(WAL) - 32) // (24 + page_size)

    fixtures = {
        "database": "app.db",
        "wal": "events.wal",
        "sqliteVersion": sqlite3.sqlite_version
    }
    expectations = {
        "database": {
            "magic": "SQLite format 3",
            "pageSize": page_size,
            "pageCount": page_count,
            "encoding": encoding,
            "integrity": integrity,
            "schema": [
                {"type": row[0], "name": row[1], "table": row[2], "rootPage": int(row[3])}
                for row in schema
            ],
            "authors": [
                {"id": int(row[0]), "name": row[1], "country": row[2]} for row in authors
            ],
            "longSummaryLength": int(book[2]),
            "books": int(query(DATABASE, "SELECT count(*) FROM books")[0][0])
        },
        "wal": {
            "frames": frames,
            "pageSize": page_size
        }
    }
    with open(os.path.join(HERE, "fixtures.json"), "w", encoding="utf-8") as handle:
        json.dump(fixtures, handle, indent=1)
        handle.write("\n")
    with open(os.path.join(HERE, "expectations.json"), "w", encoding="utf-8") as handle:
        json.dump(expectations, handle, indent=1)
        handle.write("\n")
    print(
        f"The database of {page_count} pages and the log of {frames} frames were written "
        f"with SQLite {sqlite3.sqlite_version}."
    )


if __name__ == "__main__":
    main()
