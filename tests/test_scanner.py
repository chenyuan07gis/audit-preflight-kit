import unittest

from preflight.scanner import scan_text


class ScannerTests(unittest.TestCase):
    def test_go_tombstone_rule(self) -> None:
        src = """
        handler := cache.ResourceEventHandlerFuncs{
            DeleteFunc: func(obj any) {
                item := obj.(*v1.ConfigMap)
                queue(item.Name)
            },
        }
        """
        hits = scan_text(src, "controller.go")
        self.assertEqual([h.rule_id for h in hits], ["GO-K8S-TOMBSTONE"])

    def test_go_tombstone_safe_when_unwrapped(self) -> None:
        src = """
        handler := cache.ResourceEventHandlerFuncs{
            DeleteFunc: func(obj any) {
                item, ok := obj.(*v1.ConfigMap)
                if !ok {
                    t, _ := obj.(cache.DeletedFinalStateUnknown)
                    _ = t
                }
                _ = item
            },
        }
        """
        self.assertEqual(scan_text(src, "controller.go"), [])

    def test_py_dot_segment_prefix(self) -> None:
        src = """
        normalized = artifact_path.lstrip("/")
        if not normalized.lower().startswith("workspaces/"):
            return artifact_path
        """
        hits = scan_text(src, "handlers.py")
        self.assertEqual([h.rule_id for h in hits], ["PY-DOT-SEGMENT-PREFIX"])

    def test_sol_streaming_snapshot(self) -> None:
        src = """
        function accrued() internal view returns (uint256) {
            uint256 elapsed = block.timestamp - rewardsLastPaid;
            uint256 bal = IERC20(asset()).balanceOf(address(this)) - totalDeposited;
            return bal * elapsed;
        }
        """
        hits = scan_text(src, "Vault.sol")
        self.assertEqual([h.rule_id for h in hits], ["SOL-REWARD-SNAPSHOT"])


if __name__ == "__main__":
    unittest.main()
