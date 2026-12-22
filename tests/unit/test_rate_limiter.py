"""Unit: rate limiter windows, isolation, concurrency."""
import os, sys, threading, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from mcp_gateway.gateway import RateLimiter

class TestRateLimiter(unittest.TestCase):
    def make(self):
        clock = [1000.0]
        return RateLimiter(clock=lambda: clock[0]), clock

    def test_limit_enforced(self):
        rl, _ = self.make()
        self.assertTrue(rl.allow("a", "t", 3))
        self.assertTrue(rl.allow("a", "t", 3))
        self.assertTrue(rl.allow("a", "t", 3))
        self.assertFalse(rl.allow("a", "t", 3))

    def test_per_actor_and_per_tool_isolation(self):
        rl, _ = self.make()
        self.assertTrue(rl.allow("a", "t", 1))
        self.assertFalse(rl.allow("a", "t", 1))
        self.assertTrue(rl.allow("b", "t", 1))   # other actor unaffected
        self.assertTrue(rl.allow("a", "u", 1))   # other tool unaffected

    def test_window_expiry(self):
        rl, clock = self.make()
        rl.allow("a", "t", 1)
        clock[0] += 59
        self.assertFalse(rl.allow("a", "t", 1))
        clock[0] += 2  # 61s after first hit
        self.assertTrue(rl.allow("a", "t", 1))

    def test_sliding_window_partial(self):
        rl, clock = self.make()
        rl.allow("a", "t", 2)          # t=1000
        clock[0] += 30; rl.allow("a", "t", 2)   # t=1030
        self.assertFalse(rl.allow("a", "t", 2))
        clock[0] += 31                 # first hit aged out, second remains
        self.assertTrue(rl.allow("a", "t", 2))
        self.assertFalse(rl.allow("a", "t", 2))

    def test_zero_limit_denies(self):
        rl, _ = self.make()
        self.assertFalse(rl.allow("a", "t", 0))

    def test_concurrent_exact_count(self):
        rl, _ = self.make()
        results = []
        def hit():
            results.append(rl.allow("a", "t", 50))
        threads = [threading.Thread(target=hit) for _ in range(200)]
        for t in threads: t.start()
        for t in threads: t.join()
        self.assertEqual(sum(results), 50)

if __name__ == "__main__":
    unittest.main()
