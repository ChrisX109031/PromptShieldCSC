"""Make the scripts in src/ importable from the tests."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
MODEL_DIR = os.path.join(ROOT, "promptshield_detector")
