"""LingServer v2 regression smoke entry point (delegates to Phase 1 unified smoke suite)."""
from smoke_phase1 import run_all


if __name__ == "__main__":
    run_all()
