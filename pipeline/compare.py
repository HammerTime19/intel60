"""Temporary: does the duplicate check join the two iOS exploit-kit cards?"""
import json
from pathlib import Path
import brief

cards = brief.load_json(brief.CARDS_PATH, {})["cards"]
new = [c for c in cards if c["id"] == "639d5646de"]
usage, notes = {"input": 0, "output": 0, "calls": 0, "cost": 0.0}, []
found = brief.same_incidents(brief.provider(), new, cards, usage, notes)
print("FOUND", found, notes, usage["cost"])
Path("compare.json").write_text(json.dumps({"found": found}), encoding="utf-8")
