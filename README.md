# audit-preflight-kit

Lightweight, zero-dependency static preflight scanner for manual white-box security reviews across **Go** (Kubernetes / Cloud-Native APIs), **Python** (FastAPI / Flask multi-tenant services), and **Solidity** (ERC-4626 / streaming vaults).

Designed to surface high-signal structural asymmetries for human verification rather than noisy generic lint rules.

---

## Checks Included

| Rule ID | Language | Pattern Flagged for Manual Review |
| :--- | :--- | :--- |
| `GO-K8S-TOMBSTONE` | Go | `client-go` `ResourceEventHandlerFuncs` `DeleteFunc` performing direct type assertions `obj.(*T)` without unwrapping `cache.DeletedFinalStateUnknown` |
| `GO-K8S-SUBRESOURCE-NS` | Go | Kubernetes-style `Connect` / subresource handlers unmarshaling request bodies without enforcing `cfg.SetNamespace(requestNamespace)` |
| `GO-HOST-JOIN-OPEN` | Go | User-space `securejoin.SecureJoin` followed by plain `os.Open` instead of kernel-confined `os.OpenRoot` (`openat2`) |
| `PY-DOT-SEGMENT-PREFIX` | Python | Prefix-based tenant/workspace guards (`startswith("workspaces/")`) evaluated prior to stripping `"."` and empty path segments |
| `SOL-REWARD-SNAPSHOT` | Solidity | Continuous reward streaming (`block.timestamp - lastPaid`) computed over live `IERC20.balanceOf(address(this))` without a `balanceLastKnown` snapshot |

---

## Quick Start

```bash
python3 -m preflight scan /path/to/target/repo --format table
```

JSON output for CI or triage pipelines:

```bash
python3 -m preflight scan /path/to/target/repo --format json
```

Run the self-test suite:

```bash
python3 -m unittest discover -s tests -v
```

---

## License

MIT
