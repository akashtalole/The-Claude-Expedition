# ASI05: Unexpected Code Execution (RCE)

!!! danger "Summary"
    Agents write and run code. Text also turns into code by accident: through
    `eval`, shell interpolation, unsafe deserialization or template rendering.
    The result is host or container compromise, persistence or sandbox escape.

**Lab:** [Camp 2: Tool Guardrail Traverse](../camps/camp-2-tool-guardrails.md) (`command_injection`, `eval_rce`), advanced: [Camp 8](../advanced/camp-8-death-zone.md) (`write_then_execute`)

## Threat mechanics

- **Interpreter sinks:** `eval`, `exec`, `Function()`, `os.system`, `shell=True`,
  `pickle.loads`, `yaml.load`, string-built SQL, server-side templates.
- **Agent-written code** run without review, in an environment with
  credentials and network access.
- **Dependency confusion:** the agent installs a malicious or vulnerable package
  while "fixing the build".
- **Memory or tool chains** that end in an unsafe evaluator.

## Scenarios

- A coding agent runs an unreviewed shell command in a live workspace and
  deletes production data.
- A filename such as `test.txt && rm -rf /important_data` is passed to a shell.
- An agent "patches" a vulnerability with a backdoor it was tricked into adding.
- A regenerated lockfile pulls a backdoored package version.

## Controls

- **Never evaluate model output.** Use parsers (AST walkers, JSON) and
  parameterized APIs. Use `subprocess.run(argv, shell=False)` with allowlisted binaries.
- **Sandbox all execution:** containers or microVMs, a non-root user, a
  read-only root filesystem, no network by default, CPU, memory and time limits,
  and an ephemeral workspace.
- **No direct path to production.** Agent-written changes go through review
  and CI like human ones.
- **Allowlist auto-execution;** require approval for anything else, with the
  exact command shown.
- **Scan generated code** (SAST, secret scanning, dependency checks) before running it.
- **Log** all generated code and executions.

## With Claude

- **Claude Code sandboxing** isolates Bash at the OS level, with filesystem and
  network restrictions. Turn it on for untrusted repositories, and run
  unattended agents in a devcontainer or a disposable VM.
- Avoid `--dangerously-skip-permissions` / `bypassPermissions` outside
  throwaway, network-isolated environments.
- **Claude API code execution** and **Managed Agents** run code in
  Anthropic-hosted sandboxes. Still treat their output as untrusted when it
  flows back into your systems.

## Detect

- Shell metacharacters in tool arguments
- Processes spawned by the agent that aren't on the allowlist
- Outbound connections from execution sandboxes
- Lockfile or dependency changes made by an agent

## Review checklist

- [ ] Can any model output reach `eval`, a shell, a deserializer or a template engine?
- [ ] Does execution happen in a sandbox with no secrets and no default network?
- [ ] Do agent-written changes reach production only through review and CI?
- [ ] Are dependency changes by agents pinned and reviewed?

## References

- [OWASP ASI05 Unexpected Code Execution](https://genai.owasp.org/agentic-applications-2026/asi05-unexpected-code-execution-rce/)
- OWASP LLM05:2025 Improper Output Handling
