
import os
import sqlite3

from pathlib import Path
BASE = Path(__file__).resolve().parent.parent
RESULTS = os.path.join(BASE, "results")

SOURCE = os.path.join(
    RESULTS, "model_feature_fingerprint_audit.sqlite"
)

OUTPUT = os.path.join(
    RESULTS, "corrected_feature_audits.sqlite"
)

if os.path.exists(OUTPUT):
    os.remove(OUTPUT)

src = sqlite3.connect(SOURCE)
dst = sqlite3.connect(OUTPUT)

dst.executescript("""
CREATE TABLE conflicts (
    feature_hash TEXT PRIMARY KEY
);

CREATE TABLE train_features (
    hash TEXT PRIMARY KEY
);
""")

# Attach original audit database to the output connection.
dst.execute(
    "ATTACH DATABASE ? AS source_db",
    (SOURCE,)
)

# Identify fingerprints associated with multiple labels.
dst.execute("""
INSERT INTO conflicts (feature_hash)
SELECT fingerprint
FROM source_db.fingerprint_counts
GROUP BY fingerprint
HAVING COUNT(DISTINCT label) > 1
""")

# Store all training fingerprints.
dst.execute("""
INSERT INTO train_features (hash)
SELECT DISTINCT fingerprint
FROM source_db.fingerprint_counts
WHERE split = 'TRAIN'
""")

dst.commit()

conflicts = dst.execute(
    "SELECT COUNT(*) FROM conflicts"
).fetchone()[0]

train_hashes = dst.execute(
    "SELECT COUNT(*) FROM train_features"
).fetchone()[0]

dst.close()
src.close()

print("CORRECTED AUDIT INDEXES CREATED")
print("Conflicting fingerprints:", f"{conflicts:,}")
print("Training fingerprints:", f"{train_hashes:,}")
print("Saved:", OUTPUT)
