"""Run unit + integration suites (stdlib unittest, no pytest needed).

Usage: python3 tests/run_all.py [-v]
Exit 0 only if every test passes. System + large-sample suites are separate:
  python3 system_test.py
  python3 large_scale_eval.py
"""
import os, sys, unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)

def main():
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    counts = {}
    for name in ("unit", "integration"):
        sub = loader.discover(os.path.join(ROOT, "tests", name),
                              pattern="test_*.py", top_level_dir=ROOT)
        counts[name] = sub.countTestCases()
        suite.addTests(sub)
    result = unittest.TextTestRunner(verbosity=2 if "-v" in sys.argv else 1).run(suite)
    print(f"\nunit: {counts['unit']} tests, integration: {counts['integration']} tests, "
          f"total: {sum(counts.values())}")
    print("ALL PASS" if result.wasSuccessful() else "FAILURES PRESENT")
    return 0 if result.wasSuccessful() else 1

if __name__ == "__main__":
    raise SystemExit(main())
