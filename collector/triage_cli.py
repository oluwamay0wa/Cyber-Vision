import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from agent_brain import AgentBrain
raw = sys.stdin.read().strip()
brain = AgentBrain(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "config.json"))
sys.stdout.write(brain.analyze_scan(json.loads(raw) if raw else []))