"""Regenerate data/sample_traffic.csv (synthetic, labeled)."""
import os
from traffic import CSV, load_dataset
if os.path.exists(CSV): os.remove(CSV)
print(f"Wrote {len(load_dataset())} rows to {CSV}")
