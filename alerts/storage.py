import sqlite3
import pandas as pd
import json
import json as json_lib # Avoid conflict with pandas json
import datetime

class AlertStorage:
    """
    SQLite-backed storage for Network Security Alerts.
    Provides persistence, easy querying, statistics gathering,
    and export capabilities.
    """
    def __init__(self, db_path: str):
        """
        Initializes the AlertStorage engine.
        Args:
            db_path (str): The file path where the SQLite DB should be stored.
        """
        self.db_path = db_path
        self.init_db()

    def _get_connection(self):
        """Helper function to create a database connection."""
        # Using a context manager with sqlite3 is better, but creating connections per 
        # operation prevents thread-locking issues in basic implementations.
        conn = sqlite3.connect(self.db_path)
        # Allows accessing columns by name instead of just index
        conn.row_factory = sqlite3.Row 
        return conn

    def init_db(self):
        """
        Creates the 'alerts' table if it does not already exist.
        """
        query = '''
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                timestamp TEXT,
                type TEXT,
                severity TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                details TEXT
            )
        '''
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query)
            conn.commit()

    def save(self, alert_dict: dict):
        """
        Inserts a single alert record into the database.
        """
        query = '''
            INSERT INTO alerts (alert_id, timestamp, type, severity, src_ip, dst_ip, details)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        '''
        
        # Convert timestamp to ISO format string if it's a float
        ts = alert_dict.get('timestamp')
        if isinstance(ts, (int, float)):
            try:
                # Need to append Z to denote UTC if desired, handling naive correctly for export
                ts = datetime.datetime.fromtimestamp(ts).isoformat()
            except Exception:
                ts = str(ts)
        else:
            ts = str(ts)

        values = (
            alert_dict.get('alert_id'),
            ts,
            alert_dict.get('type', 'Unknown'),
            alert_dict.get('severity', 'LOW'),
            alert_dict.get('src_ip', 'Unknown'),
            alert_dict.get('dst_ip', 'Unknown'),
            alert_dict.get('details', '')
        )

        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, values)
                conn.commit()
        except sqlite3.Error as e:
            print(f"Database error while saving alert: {e}")

    def get_recent(self, n=50):
        """
        Retrieves the last N recorded alerts, ordered by timestamp descending.
        Returns a list of dictionaries.
        """
        query = 'SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?'
        
        results = []
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, (n,))
            rows = cursor.fetchall()
            
            # Convert sqlite3.Row objects to standard dictionaries
            temp_results = [dict(row) for row in rows]
            
            # Reverse list back to chronological order (oldest -> newest in the N subset)
            results = temp_results[::-1]
            
        return results

    def get_by_type(self, attack_type: str):
        """
        Filters and returns alerts matching a specific attack type substring.
        """
        # Using LIKE to allow partial matches (e.g., matching DoS without specific variant)
        query = 'SELECT * FROM alerts WHERE type LIKE ? ORDER BY timestamp DESC'
        search_pattern = f'%{attack_type}%'
        
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, (search_pattern,))
            rows = cursor.fetchall()
            return [dict(row) for row in rows]
            
    def get_stats(self):
        """
        Generates summary statistics across all recorded alerts.
        Returns:
            dict: Contains 'total', 'by_type', 'by_severity', and 'top_attackers'
        """
        stats = {
            'total': 0,
            'by_type': {},
            'by_severity': {},
            'top_attackers': []
        }
        
        with self._get_connection() as conn:
            cursor = conn.cursor()
            
            # 1. Total counts
            cursor.execute('SELECT COUNT(*) FROM alerts')
            stats['total'] = cursor.fetchone()[0]
            
            # 2. Breakdowns by Severity
            cursor.execute('SELECT severity, COUNT(*) FROM alerts GROUP BY severity')
            for row in cursor.fetchall():
                stats['by_severity'][row['severity']] = row[1]
                
            # 3. Breakdowns by Attack Type
            cursor.execute('SELECT type, COUNT(*) FROM alerts GROUP BY type')
            for row in cursor.fetchall():
                stats['by_type'][row['type']] = row[1]
                
            # 4. Top 5 attacking Source IPs
            cursor.execute('SELECT src_ip, COUNT(*) as ip_count FROM alerts GROUP BY src_ip ORDER BY ip_count DESC LIMIT 5')
            for row in cursor.fetchall():
                # Append a dictionary for easier consumption by frontends
                stats['top_attackers'].append({'ip': row['src_ip'], 'count': row['ip_count']})
                
        return stats

    def export_csv(self, filepath: str):
        """
        Exports all alerts to a CSV file using Pandas.
        """
        try:
            with self._get_connection() as conn:
                df = pd.read_sql_query('SELECT * FROM alerts', conn)
                df.to_csv(filepath, index=False)
                print(f"Successfully exported alerts to {filepath}")
        except Exception as e:
            print(f"Failed to export CSV: {e}")

    def export_json(self, filepath: str):
        """
        Exports all alerts to a JSON file.
        """
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('SELECT * FROM alerts')
                rows = cursor.fetchall()
                data = [dict(row) for row in rows]
                
                with open(filepath, 'w') as f:
                    json_lib.dump(data, f, indent=4)
                print(f"Successfully exported alerts to {filepath}")
        except Exception as e:
             print(f"Failed to export JSON: {e}")