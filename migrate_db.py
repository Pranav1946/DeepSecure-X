import json
import shutil
import sqlite3
from pathlib import Path


DB_PATH = Path("deepsecure.db")
BACKUP_PATH = Path("deepsecure_backup_before_migration.db")


def load_results(value):
    if not value:
        return {}, []
    parsed = value if isinstance(value, (dict, list)) else json.loads(value)
    if isinstance(parsed, list):
        return {}, parsed
    if isinstance(parsed, dict):
        findings = parsed.get("findings", [])
        return parsed, findings if isinstance(findings, list) else []
    return {}, []


def main():
    if not DB_PATH.exists():
        raise SystemExit(f"ERROR: {DB_PATH} not found.")

    if not BACKUP_PATH.exists():
        shutil.copy2(DB_PATH, BACKUP_PATH)
        print(f"[OK] Backup created: {BACKUP_PATH}")
    else:
        print(f"[OK] Backup already exists: {BACKUP_PATH}")

    connection = sqlite3.connect(DB_PATH)
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        cursor = connection.cursor()
        tables = {
            row[0]
            for row in cursor.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        if "users" not in tables or "scans" not in tables:
            raise RuntimeError("Expected users and scans tables were not found.")

        scan_columns = {
            row[1] for row in cursor.execute("PRAGMA table_info(scans)")
        }
        if "security_score" not in scan_columns:
            cursor.execute("ALTER TABLE scans ADD COLUMN security_score INTEGER")
        if "risk_level" not in scan_columns:
            cursor.execute("ALTER TABLE scans ADD COLUMN risk_level TEXT")

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                rule_id TEXT,
                name TEXT,
                type TEXT,
                severity TEXT,
                description TEXT,
                evidence TEXT,
                recommendation TEXT,
                line INTEGER,
                code TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
            )
            """
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_vulnerabilities_scan_id "
            "ON vulnerabilities(scan_id)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id)"
        )
        cursor.execute(
            """
            CREATE VIEW IF NOT EXISTS developer_scan_report AS
            SELECT
                u.id AS user_id,
                u.username,
                u.email,
                s.id AS scan_id,
                s.language,
                s.status AS scan_status,
                s.vulnerabilities_found,
                s.security_score,
                s.risk_level,
                v.id AS vulnerability_id,
                v.rule_id,
                v.name AS vulnerability_name,
                v.type AS vulnerability_type,
                v.severity,
                v.description,
                v.evidence,
                v.recommendation,
                v.line,
                v.code
            FROM users AS u
            INNER JOIN scans AS s ON s.user_id = u.id
            LEFT JOIN vulnerabilities AS v ON v.scan_id = s.id
            """
        )

        migrated = 0
        updated_scans = 0
        scans = cursor.execute("SELECT id, results FROM scans ORDER BY id").fetchall()
        for scan_id, raw_results in scans:
            try:
                metadata, findings = load_results(raw_results)
            except (TypeError, json.JSONDecodeError):
                print(f"[WARN] Skipping invalid JSON for scan {scan_id}")
                continue

            if metadata:
                cursor.execute(
                    "UPDATE scans SET security_score = ?, risk_level = ? WHERE id = ?",
                    (metadata.get("security_score"), metadata.get("risk_level"), scan_id),
                )
                updated_scans += 1

            existing = cursor.execute(
                "SELECT COUNT(*) FROM vulnerabilities WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()[0]
            if existing:
                continue

            for finding in findings:
                if not isinstance(finding, dict):
                    continue
                rule_id = finding.get("rule_id")
                name = finding.get("name")
                cursor.execute(
                    """
                    INSERT INTO vulnerabilities (
                        scan_id, rule_id, name, type, severity, description,
                        evidence, recommendation, line, code
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        scan_id,
                        rule_id,
                        name,
                        finding.get("type") or rule_id or name,
                        finding.get("severity"),
                        finding.get("description"),
                        finding.get("evidence"),
                        finding.get("recommendation"),
                        finding.get("line"),
                        finding.get("code"),
                    ),
                )
                migrated += 1

        connection.commit()
        users = cursor.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        vulnerability_count = cursor.execute(
            "SELECT COUNT(*) FROM vulnerabilities"
        ).fetchone()[0]
        report_rows = cursor.execute(
            "SELECT COUNT(*) FROM developer_scan_report"
        ).fetchone()[0]
        print("MIGRATION COMPLETED")
        print(f"Users: {users}")
        print(f"Scans: {len(scans)}")
        print(f"Scans with metadata updated: {updated_scans}")
        print(f"Findings migrated: {migrated}")
        print(f"Vulnerabilities: {vulnerability_count}")
        print(f"Developer report rows: {report_rows}")
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


if __name__ == "__main__":
    main()