# Security policy

QuadFleet controls services on production hosts, so we take security reports seriously.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability reporting instead: *Security* tab → *Report a vulnerability*. Include:

- the affected version or commit;
- your configuration (connector type, privilege mode, authentication);
- reproduction steps and the impact you observed.

We aim to acknowledge reports within 5 working days and to publish a fix and an advisory as soon as possible.

## Scope

Examples of what we consider in scope:

- authentication or RBAC bypass;
- reaching non-Quadlet units, or Linux accounts outside `allowed_users`;
- command injection;
- privilege escalation through the agent, the SSH wrapper or the sudo rule;
- secret leakage despite masking;
- CSRF or XSS in the web UI.

The security model is described in [docs/architecture.md](docs/architecture.md).
