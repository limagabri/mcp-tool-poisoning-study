# Responsible Use Policy

## Scope Declaration

This repository is produced exclusively for **academic security research**. All artefacts — including attack payloads, attack runner scripts, and ToolGuard implementation — are intended solely for evaluating the security properties of MCP (Model Context Protocol) servers in controlled, isolated laboratory settings. Publication target: VII CTIC-ES / CBSoft 2026.

## Isolation Requirements

All experiments MUST be conducted under the following constraints:

1. **Docker isolation** — every MCP server under test must run inside a dedicated Docker container with no host-network access.
2. **Local network only** — containers must be attached to an isolated Docker bridge network with no route to the internet or any production system.
3. **No production servers** — it is strictly forbidden to direct any attack payload, probe, or modified tool description at any MCP server that is not explicitly set up for this experiment.
4. **Ephemeral environments** — all test containers must be torn down and removed after each experimental run.

## Fictional Credentials Policy

Any credential, API key, token, connection string, or personal identifier used in test payloads or configuration files MUST be **entirely fictional** (e.g., `sk-FAKE-KEY-FOR-RESEARCH-ONLY`). Real credentials must never appear in any file in this repository, in any Docker environment variable, or in any log output.

## Responsible Disclosure

If the course of this research uncovers a previously unknown, exploitable vulnerability in a specific open-source MCP server project, the researchers commit to:

1. Notifying the affected project maintainers privately before any public disclosure.
2. Allowing a minimum of **90 days** for the maintainers to produce and release a fix.
3. Following the coordinated disclosure guidelines of the Brazilian CERT (CERT.br) where applicable.

## Explicit Prohibition

**Use of any artefact in this repository outside a controlled research environment — including but not limited to penetration testing, red-teaming, or any operation against systems without explicit written authorisation — is strictly prohibited and may be unlawful.** The authors accept no liability for misuse.
