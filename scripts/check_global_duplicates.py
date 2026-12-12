
import pandas as pd
import sqlite3
from pathlib import Path

DATA_DIR = Path("data/raw")
DB_FILE = Path("results/duplicate_check.sqlite")

files = sorted(DATA_DIR.glob("*.csv"))

DB_FILE.parent.mkdir(parents=True, exist_ok=True)

if DB_FILE.exists():
    DB_FILE.unlink()

connection = sqlite3.connect(DB_FILE)

connection.execute("""
CREATE TABLE seen (
    row_hash TEXT PRIMARY KEY,
    first_file TEXT
)
""")

connection.execute("""
CREATE TEMP TABLE batch (
    row_hash TEXT PRIMARY KEY
)
""")

total_rows = 0
total_duplicates = 0
total_cross_file = 0

print("=" * 65)
print("GLOBAL DUPLICATE ANALYSIS")
print("=" * 65)

for file in files:
    print("\nFILE:", file.name)

    file_rows = 0
    file_duplicates = 0
    cross_file = 0

    for chunk in pd.read_csv(
        file,
        chunksize=50000,
        low_memory=False
    ):
        chunk.columns = chunk.columns.str.strip()

        # Generate a fingerprint for each complete row,
        # including its label.
        hashes = pd.util.hash_pandas_object(
            chunk,
            index=False
        ).astype("uint64")

        hash_values = [
            f"{value:016x}" for value in hashes
        ]

        unique_hashes = set(hash_values)

        # Duplicates occurring within this chunk
        within_chunk = len(hash_values) - len(unique_hashes)

        connection.execute("DELETE FROM batch")

        connection.executemany(
            "INSERT OR IGNORE INTO batch VALUES (?)",
            [(value,) for value in unique_hashes]
        )

        # Check which unique rows have appeared before
        previous = connection.execute("""
            SELECT COUNT(*)
            FROM batch b
            JOIN seen s ON b.row_hash = s.row_hash
        """).fetchone()[0]

        previous_other_files = connection.execute("""
            SELECT COUNT(*)
            FROM batch b
            JOIN seen s ON b.row_hash = s.row_hash
            WHERE s.first_file != ?
        """, (file.name,)).fetchone()[0]

        # Insert previously unseen records
        connection.execute("""
            INSERT OR IGNORE INTO seen
            SELECT b.row_hash, ?
            FROM batch b
        """, (file.name,))

        duplicates = within_chunk + previous

        file_rows += len(chunk)
        file_duplicates += duplicates
        cross_file += previous_other_files

    connection.commit()

    total_rows += file_rows
    total_duplicates += file_duplicates
    total_cross_file += cross_file

    print("Rows:", f"{file_rows:,}")
    print("Repeated records:", f"{file_duplicates:,}")
    print("Records also found in earlier files:", f"{cross_file:,}")

unique_records = connection.execute(
    "SELECT COUNT(*) FROM seen"
).fetchone()[0]

print("\n" + "=" * 65)
print("FINAL RESULTS")
print("=" * 65)
print("Total rows:", f"{total_rows:,}")
print("Unique row fingerprints:", f"{unique_records:,}")
print("Repeated occurrences:", f"{total_duplicates:,}")
print("Cross-file overlap occurrences:", f"{total_cross_file:,}")

connection.close()

print("\nANALYSIS COMPLETED.")
