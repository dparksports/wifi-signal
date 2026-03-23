import csv
import glob
import os
import sys
from collections import defaultdict

# Find the most recently modified CSV session file
csv_files = glob.glob("target_events_*.csv")
if not csv_files:
    if os.path.exists("target_events.csv"):
        CSV_FILENAME = "target_events.csv"
    else:
        print("No CSV log files found! Keep running event.py to generate logging data first.")
        sys.exit(1)
else:
    # Sort files by creation/modification time, newest first
    csv_files.sort(key=os.path.getmtime, reverse=True)
    CSV_FILENAME = csv_files[0]

print(f"Loading data from newest session: {CSV_FILENAME}\n")

def get_bucket(dbm_str):
    try:
        dbm = int(dbm_str)
        # Groups signal strictly into 10-dBm ranges:
        # e.g. -45 belongs to the "-40s" bucket
        bucket = (abs(dbm) // 10) * 10
        return f"-{bucket}s dBm"
    except ValueError:
        return "Unknown"

if __name__ == "__main__":
    buckets = defaultdict(list)
    try:
        with open(CSV_FILENAME, mode='r') as f:
            reader = csv.DictReader(f)
            for row in reader:
                bucket = get_bucket(row["Signal_dBm"])
                buckets[bucket].append(row)
                
        print(f"--- Events Grouped by Signal Buckets ---")
        
        # Sort buckets purely by numerical strength (strongest first, e.g. -30s -> -90s)
        def sort_key(b):
            if 's' in b:
                return int(b.split('s')[0].replace('-', ''))
            return 999
            
        for bucket_name in sorted(buckets.keys(), key=sort_key):
            events = buckets[bucket_name]
            print(f"\n[ {bucket_name} Range ] ({len(events)} total events)")
            print(f"{'Time':<20} | {'Direction':<9} | {'Other Device':<25} | {'Event':<10} | {'dBm'}")
            print("-" * 85)
            
            # Print up to the most recent 15 events for this bucket
            for row in events[-15:]:
                t = row.get("Timestamp", "")[11:19]  # Just HH:MM:SS
                print(f"{t:<20} | {row.get('Direction',''):<9} | {row.get('Other_Device',''):<25} | {row.get('Event_Type',''):<10} | {row.get('Signal_dBm','')}")
                
    except FileNotFoundError:
        print(f"Could not find {CSV_FILENAME}. Keep running event.py to generate logging data first.")
