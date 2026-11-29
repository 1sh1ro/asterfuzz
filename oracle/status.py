"""Read-only oracle diagnostics, shared by the runner CLI and the tests."""

def print_oracle_registry():
    """What the run will dispatch to, before any boot: name, layer, gate."""
    from . import base
    rows = base.REGISTRY
    width = max(len(o.name) for o in rows)
    print(f"[af] {len(rows)} oracles registered:", flush=True)
    for o in rows:
        first = (o.__doc__ or "").strip().splitlines()[0] if o.__doc__ else ""
        state = "" if o.active else "  (inactive: no live driver satisfies its gate)"
        print(f"[af]   {o.name:<{width}}  {o.layer:<2}  "
              f"gate: {o.gate:<44} {first}{state}", flush=True)


def print_oracle_summary(totals, rounds):
    """Per-oracle scoreboard for the run: enabled/applied and what it found.

    `applied` is the honest number: an oracle whose gate did not hold on a
    round did not read that round's evidence, and a run report that only
    counts findings makes a check that never ran look like a check that
    passed.
    """
    if not totals or not rounds:
        return
    width = max(len(n) for n in totals)
    print(f"[af] oracle status over {rounds} judged round(s):", flush=True)
    for name in sorted(totals, key=lambda n: (totals[n]["layer"], n)):
        row = totals[name]
        print(f"[af]   {name:<{width}}  {row['layer']:<2}  "
              f"applied {row['applied']:>3}/{rounds:<3} "
              f"findings {row['findings']:>3}  gate: {row['gate']}"
              + ("" if row.get("active", True) else "  INACTIVE"),
              flush=True)
