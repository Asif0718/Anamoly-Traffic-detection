import sqlite3

conn = sqlite3.connect('attack_logs.db')
cursor = conn.cursor()

cursor.execute('SELECT * FROM logs ORDER BY id DESC')
logs = cursor.fetchall()

columns = ['id', 'timestamp', 'ip_address', 'method', 'path', 
           'query_params', 'user_agent', 'threat_status', 'ml_analysis', 'confidence']

print("=" * 120)
print(f"Total records: {len(logs)}")
if len(logs)==0:
    print("No logs found in the database.") 
print("=" * 120)

for log in logs:
    print()
    for col, val in zip(columns, log):
        print(f"  {col:<15}: {val}")
    print("-" * 120)

conn.close()