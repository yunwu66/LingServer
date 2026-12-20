# LingDesktop local AI experiment (archived candidate)

This is an experimental source archive, not a production release. It preserves the Qwen3.5-0.8B / llama.cpp vision-assisted desktop control candidate, DOM/accessibility/template/vision fusion, policy checks, and selected test harnesses. The intended use is a narrow desktop operation assistant for an upstream agent, not an independent server-management agent.

## Status

Previously reported ai1 tests: real vision inference succeeded; 20.28 tokens/s, hot vision median 1.463 s, cold first image 12.202 s, peak cgroup memory 3238.83 MiB, 16/24 continuous tasks succeeded, 8/8 real visual deception cases rejected, 72/72 fixed-response safety cases rejected, no OOM in that run. These are historical results, not independently rerun for this archive. Production registration and reliability acceptance were incomplete. The production LingDesktop remains unchanged.

## Contents and cautions

- Root: candidate inference, grounding, fusion, policy and tests, model/runtime hash pins, example configuration, and upstream attribution.
- `acceptance/`: historical ai1 harnesses, including the in-test inference worker replacement used in final joint/reload tests. These are environment-specific historical scripts, not general installation commands. They expect the original workspace and a temporary Supervisor, so do not execute on production without adapting and reviewing them.
- `lifecycle/`: candidate lifecycle adapter and simulated checks; not an installed or production-approved manager.
- Model: https://huggingface.co/unsloth/Qwen3.5-0.8B-GGUF (Q4_K_M + mmproj-F16); runtime: https://github.com/ggml-org/llama.cpp. Model weights and binaries are not included; obtain matching versions and verify pins before use.
- No production data, credentials, recovery keys, backups, browser profiles or private configuration included. Configuration and registry files are examples/candidates only. Preserve upstream notices. Do not expose the inference service publicly or relax the ordinary Shell sandbox.
